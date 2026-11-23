#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
WorkBuddy 每日签到 + 猫猫旅行  ＋  Trae 每日签到（单文件版，纯标准库）。

本地：直接 `python checkin.py` 即可，一条命令跑完两条产品线：
      · WorkBuddy：从本机登录态后台解密 token（无窗口 Node 子进程），签到 + 猫猫旅行；
      · Trae：直接离线解密 storage.json 里的凭据与设备号，签到领积分。
      两者都不需要提前打开或登录客户端。
      `python checkin.py --refresh` 可只刷新 WorkBuddy token 不执行签到。
      `python checkin.py --status` 只读查 Trae 今日状态；`--force` 忽略当日状态文件。
云端：GitHub Actions 只认环境变量 Secrets，不读取本机登录态、不启动客户端。

设计要点：
  1. 两个模块彼此隔离：任一模块异常都不影响另一模块的结果；
  2. 幂等：先查状态，已签不重领；Trae 当天成功结果记入状态文件；
  3. 猫猫模块异常不影响 WorkBuddy 签到结论；
  4. token 只在内存与本地文件中流转，日志脱敏，不落命令行。
纯标准库，零第三方依赖。
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import platform
import random
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

API_BASE = os.environ.get("WORKBUDDY_ENDPOINT", "https://www.codebuddy.cn").rstrip("/")
CHECKIN_STATUS_URL = f"{API_BASE}/v2/billing/meter/checkin-activity-status"
DAILY_CHECKIN_URL = f"{API_BASE}/v2/billing/meter/daily-checkin"
TRAVEL_BASE = f"{API_BASE}/v2/activity/growth/buddy/travel"
REQUEST_TIMEOUT = 20
MAX_RETRY = 3
CODE_NO_NETWORK = -1

# ---- 本地 token 解密相关 ----
AUTH_TIMEOUT = 120.0
AUTH_TIMEOUT_SLICE = 45.0
AUTH_TIMEOUT_STEP = 2.0
INPUT_LIMIT = 65536
OUTPUT_LIMIT = 65536
TOKEN_RE = re.compile(r"[A-Za-z0-9._~+/-]+=*")

_WIN_AUTH_FILE = (
    Path(os.environ.get("LOCALAPPDATA", ""))
    / "CodeBuddyExtension"
    / "Data/Public/auth/workbuddy-desktop.info"
)
_MAC_AUTH_FILE = (
    Path.home()
    / "Library/Application Support/CodeBuddyExtension"
    / "Data/Public/auth/workbuddy-desktop.info"
)
_CLOUD_CONFIG_FILE = Path(__file__).resolve().parent / "config.json"

# Trae 模块的本地缓存 / 状态文件
HERE = Path(__file__).resolve().parent
CACHE_FILE = HERE / ".trae_token_cache.json"
STATE_FILE = HERE / ".trae_checkin_state.json"

# 固定代码只出现在 argv；加密信封走 stdin，构建材料不出本进程。仅支持 sym-v1 / suite 1。
# 以 ELECTRON_RUN_AS_NODE=1 启动客户端二进制，不打开应用窗口，也不需要用户先登录。
AUTH_HELPER_JS = r"""
'use strict';
const crypto = require('crypto');
const inputLimit = 65536;
const failure = reason => { throw {reason}; };
const object = x => x !== null && typeof x === 'object' && !Array.isArray(x);
function base64(value, length) {
  if (typeof value !== 'string' || value.length > inputLimit) failure('INVALID_FORMAT');
  const bytes = Buffer.from(value, 'base64');
  if (bytes.toString('base64') !== value || (length !== undefined && bytes.length !== length))
    failure('INVALID_FORMAT');
  return bytes;
}
function utf8(bytes) {
  const text = bytes.toString('utf8');
  if (!Buffer.from(text, 'utf8').equals(bytes)) failure('INVALID_FORMAT');
  return text;
}
function decode(value) {
  if (!object(value) || Object.keys(value).sort().join(',') !== '$wbEncrypted,envelope' || value.$wbEncrypted !== 1)
    failure('UNSUPPORTED_ENVELOPE');
  let envelope;
  try { envelope = JSON.parse(utf8(base64(value.envelope))); }
  catch (e) { failure(e.reason || 'INVALID_FORMAT'); }
  if (!object(envelope) || !Number.isInteger(envelope.suite)) failure('INVALID_FORMAT');
  if (envelope.suite !== 1) failure('UNSUPPORTED_ENVELOPE');
  if (Object.keys(envelope).sort().join(',') !== 'authTag,ciphertext,keyId,nonce,suite' ||
      typeof envelope.keyId !== 'string' || !/^[0-9a-f]{16}$/.test(envelope.keyId)) failure('INVALID_FORMAT');
  return {keyId: envelope.keyId, nonce: base64(envelope.nonce, 12),
    tag: base64(envelope.authTag, 16), ciphertext: base64(envelope.ciphertext)};
}
function nativeStorage() {
  try {
    const storage = process._linkedBinding('electron_browser_workbuddy_storage');
    if (typeof storage.loggerGet !== 'function') failure('RUNTIME_UNAVAILABLE');
    return storage;
  } catch (_) { failure('RUNTIME_UNAVAILABLE'); }
}
function decrypt(envelope) {
  let payload;
  try { payload = JSON.parse(nativeStorage().loggerGet()); }
  catch (_) { failure('RUNTIME_UNAVAILABLE'); }
  let key;
  let plaintext;
  try {
    if (!object(payload) || payload.version !== 1) failure('RUNTIME_UNAVAILABLE');
    let secret;
    try { secret = base64(payload.atRestSecretKey, 32); }
    catch (_) { failure('RUNTIME_UNAVAILABLE'); }
    const empty = secret.every(b => b === 0);
    secret.fill(0);
    if (empty) failure('RUNTIME_UNAVAILABLE');
    key = crypto.createHash('sha256').update(payload.atRestSecretKey, 'utf8').digest();
    payload = null;
    if (crypto.createHash('sha256').update(key).digest('hex').slice(0, 16) !== envelope.keyId)
      failure('KEY_MISMATCH');
    const lp = s => {
      const bytes = Buffer.from(s, 'utf8');
      const length = Buffer.alloc(4); length.writeUInt32BE(bytes.length);
      return Buffer.concat([length, bytes]);
    };
    const aad = Buffer.concat([Buffer.from('WB-AAD\0', 'ascii'), Buffer.from([1]),
      lp('WBEV1'), lp('sym-v1'), Buffer.from([0, 0, 0, 1]), lp(envelope.keyId), Buffer.from([2, 0, 0])]);
    try {
      const cipher = crypto.createDecipheriv('aes-256-gcm', key, envelope.nonce, {authTagLength: 16});
      cipher.setAAD(aad); cipher.setAuthTag(envelope.tag);
      plaintext = Buffer.concat([cipher.update(envelope.ciphertext), cipher.final()]);
    } catch (_) { failure('DECRYPT_FAILED'); }
    const token = utf8(plaintext);
    if (!token.length || token.length > 32768 || !/^[A-Za-z0-9._~+\/-]+=*$/.test(token))
      failure('INVALID_FORMAT');
    return token;
  } finally {
    if (key) key.fill(0);
    if (plaintext) plaintext.fill(0);
  }
}
let chunks = [], size = 0;
function reply(value) {
  process.stdout.write(JSON.stringify({version: 1, ...value}), () => process.exit(value.ok ? 0 : 1));
}
process.stdin.on('data', chunk => {
  size += chunk.length;
  if (size > inputLimit) reply({ok: false, reason: 'INVALID_FORMAT'});
  else chunks.push(chunk);
});
process.stdin.on('error', () => reply({ok: false, reason: 'HELPER_PROTOCOL'}));
process.stdin.on('end', () => {
  try {
    const request = JSON.parse(utf8(Buffer.concat(chunks))); chunks = [];
    if (!object(request) || request.version !== 1) failure('HELPER_PROTOCOL');
    if (request.operation === 'probe') {
      nativeStorage();
      if (!crypto.getCiphers().includes('aes-256-gcm')) failure('RUNTIME_UNAVAILABLE');
      reply({ok: true, electron: process.versions.electron || 'unknown'});
    } else if (request.operation === 'decrypt') {
      reply({ok: true, accessToken: decrypt(decode(request.value))});
    } else failure('HELPER_PROTOCOL');
  } catch (e) {
    const reasons = ['INVALID_FORMAT','UNSUPPORTED_ENVELOPE','RUNTIME_UNAVAILABLE',
      'KEY_MISMATCH','DECRYPT_FAILED','HELPER_PROTOCOL'];
    reply({ok: false, reason: reasons.includes(e.reason) ? e.reason : 'HELPER_PROTOCOL'});
  }
});
"""


def log(msg: str) -> None:
    line = f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] {msg}"
    try:
        print(line, flush=True)
    except UnicodeEncodeError:
        print(line.encode("utf-8", errors="replace").decode("utf-8", errors="replace"), flush=True)


def masked(value):
    """日志脱敏：长字符串只保留首尾。"""
    if isinstance(value, dict):
        return {k: masked(v) for k, v in value.items()}
    if isinstance(value, list):
        return [masked(v) for v in value]
    if isinstance(value, str) and len(value) > 24:
        return value[:6] + "***" + value[-4:]
    return value


def dig(obj, *keys):
    """逐层取值，任一层缺失返回 None。"""
    for k in keys:
        if isinstance(obj, dict) and k in obj:
            obj = obj[k]
        else:
            return None
    return obj


def unwrap(payload):
    """服务端统一 {code,msg,data} 信封，业务字段在 data 里。"""
    if isinstance(payload, dict) and isinstance(payload.get("data"), dict):
        return payload["data"]
    return payload if isinstance(payload, dict) else {}


def is_ci() -> bool:
    """云端环境：只走环境变量，绝不触碰本地登录态。"""
    return bool(os.environ.get("GITHUB_ACTIONS") or os.environ.get("CI"))


# ---------------------------------------------------------------- 本地 token 解密

def find_auth_file():
    override = os.environ.get("WORKBUDDY_AUTH_FILE")
    if override:
        return override if os.path.exists(override) else None
    for c in (_WIN_AUTH_FILE, _MAC_AUTH_FILE,
              Path.home() / ".workbuddy" / "auth" / "workbuddy-desktop.info"):
        if c.exists():
            return c
    return None


def find_runtime():
    override = os.environ.get("WORKBUDDY_EXE")
    if override:
        if os.path.isfile(override):
            return os.path.abspath(override)
        raise RuntimeError("WORKBUDDY_EXE 指向的文件不存在")
    home = os.path.expanduser("~")
    local = os.environ.get("LOCALAPPDATA") or os.path.join(home, "AppData", "Local")
    candidates = [os.path.join(local, "Programs", "WorkBuddy", "WorkBuddy.exe")]
    for name in ("ProgramFiles", "ProgramFiles(x86)"):
        if os.environ.get(name):
            candidates.append(os.path.join(os.environ[name], "WorkBuddy", "WorkBuddy.exe"))
    for root in ("C:/", "D:/", "E:/"):
        candidates.append(os.path.join(root, "WorkBuddy", "WorkBuddy.exe"))
        candidates.append(os.path.join(root, "Program Files (x86)", "workbuddy", "WorkBuddy.exe"))
        candidates.append(os.path.join(root, "Program Files", "WorkBuddy", "WorkBuddy.exe"))
    for path in candidates:
        if os.path.isfile(path):
            return os.path.abspath(path)
    found = _registry_runtime()
    if found:
        return found
    raise RuntimeError("未找到 WorkBuddy 客户端安装位置，可设置 WORKBUDDY_EXE 环境变量")


def _registry_runtime():
    try:
        import winreg
    except ImportError:
        return None
    subkey = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
    for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        for view in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
            try:
                with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ | view) as root:
                    for i in range(winreg.QueryInfoKey(root)[0]):
                        try:
                            with winreg.OpenKey(root, winreg.EnumKey(root, i)) as entry:
                                name, _ = winreg.QueryValueEx(entry, "DisplayName")
                                if not isinstance(name, str) or "workbuddy" not in name.lower():
                                    continue
                                icon, _ = winreg.QueryValueEx(entry, "DisplayIcon")
                                if isinstance(icon, str):
                                    path = icon.split(",")[0].strip().strip('"')
                                    if os.path.isfile(path):
                                        return os.path.abspath(path)
                        except OSError:
                            continue
            except OSError:
                continue
    return None


def run_helper(exe, request):
    data = json.dumps(dict(request, version=1), ensure_ascii=True).encode("ascii")
    env = {k: v for k, v in os.environ.items()
           if not k.upper().startswith(("NODE_", "ELECTRON_", "WORKBUDDY_"))}
    env["ELECTRON_RUN_AS_NODE"] = "1"
    proc = subprocess.Popen(
        [exe, "-e", AUTH_HELPER_JS],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env=env, shell=False,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    deadline = time.monotonic() + AUTH_TIMEOUT
    wait = min(AUTH_TIMEOUT_SLICE, AUTH_TIMEOUT)
    sent = False
    while True:
        try:
            if sent:
                out, _ = proc.communicate(timeout=wait)
            else:
                sent = True
                out, _ = proc.communicate(data, timeout=wait)
            break
        except subprocess.TimeoutExpired:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                proc.kill()
                proc.communicate()
                raise RuntimeError("解密助手超时")
            wait = max(min(wait * AUTH_TIMEOUT_STEP, remaining), 0.5)
            log(f"   · 解密助手仍在启动，继续等待（总时限剩余 {remaining:.0f} 秒）")
    if len(out) > OUTPUT_LIMIT:
        raise RuntimeError("解密助手输出超限")
    try:
        reply = json.loads(out.decode("utf-8"))
    except (ValueError, UnicodeError):
        raise RuntimeError("解密助手返回无效结果")
    if reply.get("ok") is not True:
        raise RuntimeError("解密失败：" + str(reply.get("reason", "UNKNOWN")))
    return reply


def _local_auth_meta():
    """从本地登录态补充账号信息（不取 token）。"""
    auth_file = find_auth_file()
    if not auth_file:
        return {}
    try:
        data = json.loads(Path(auth_file).read_text(encoding="utf-8"))
    except Exception:
        return {}
    account = data.get("account") or {}
    nickname = account.get("nickname")
    nickname = nickname.strip() if isinstance(nickname, str) else ""  # 加密字段可能是 dict，跳过
    domain = (data.get("auth") or {}).get("domain")
    domain = domain.strip() if isinstance(domain, str) else ""
    eid = account.get("enterpriseId") or account.get("enterprise_id") or ""
    eid = eid.strip() if isinstance(eid, str) else ""
    return {
        "account_name": nickname or "本地账号",
        "uid": (account.get("uid") or "").strip() or None,
        "domain": domain or "www.workbuddy.cn",
        "enterprise_id": eid or None,
    }


def decrypt_local_token() -> str:
    """从本机登录态取明文 token：明文直接用，加密信封后台解密。"""
    auth_file = find_auth_file()
    if not auth_file:
        raise RuntimeError("未找到本地登录态文件")
    try:
        session = json.loads(Path(auth_file).read_text(encoding="utf-8"))
    except Exception as e:
        raise RuntimeError(f"读取本地登录态失败: {e}")
    raw = (session.get("auth") or {}).get("accessToken")
    if isinstance(raw, str) and raw.strip():
        token = raw.strip()
    elif isinstance(raw, dict):
        log("   · 登录态为加密信封，正在后台解密（不打开 WorkBuddy 窗口，首次约 10~80 秒）…")
        token = run_helper(find_runtime(), {"operation": "decrypt", "value": raw})["accessToken"]
    else:
        raise RuntimeError("本地登录态缺少 accessToken，请先在 WorkBuddy 中登录过一次")
    if not (isinstance(token, str) and TOKEN_RE.fullmatch(token)):
        raise RuntimeError("token 格式异常")
    return token


def refresh_token_from_local() -> str | None:
    """自动刷新 token 并写回 config.json；云端环境禁用。"""
    if is_ci():
        log("[x] 云端环境不支持从本机登录态刷新，请更新 GitHub Secret")
        return None
    try:
        token = decrypt_local_token()
    except RuntimeError as e:
        log(f"[x] token 自动刷新失败：{e}")
        return None
    cfg = {}
    if _CLOUD_CONFIG_FILE.exists():
        try:
            cfg = json.loads(_CLOUD_CONFIG_FILE.read_text(encoding="utf-8")) or {}
        except Exception:
            cfg = {}
    cfg["access_token"] = token
    for key, value in _local_auth_meta().items():
        if not cfg.get(key) and value:
            cfg[key] = value
    _CLOUD_CONFIG_FILE.write_text(
        json.dumps(cfg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    log(f"[ok] token 已自动刷新并写入 config.json（长度 {len(token)}，未打开 WorkBuddy 窗口）")
    return token


# ---------------------------------------------------------------- 凭证

def _read_local_auth(auth_file: Path) -> dict | None:
    if not auth_file.exists():
        return None
    try:
        return json.loads(auth_file.read_text(encoding="utf-8"))
    except Exception as e:
        log(f"[!] 读取 auth 文件失败 ({auth_file}): {e}")
        return None


def _creds_from_env() -> dict | None:
    token = os.environ.get("WORKBUDDY_ACCESS_TOKEN", "").strip()
    if not token or token.startswith("{"):
        return None
    return {
        "access_token": token,
        "account_name": os.environ.get("WORKBUDDY_ACCOUNT_NAME", "环境变量账号"),
        "uid": os.environ.get("WORKBUDDY_UID", "").strip() or None,
        "domain": os.environ.get("WORKBUDDY_DOMAIN", "www.codebuddy.cn").strip(),
        "enterprise_id": os.environ.get("WORKBUDDY_ENTERPRISE_ID", "").strip() or None,
    }


def _creds_from_config() -> dict | None:
    if not _CLOUD_CONFIG_FILE.exists():
        return None
    try:
        data = json.loads(_CLOUD_CONFIG_FILE.read_text(encoding="utf-8"))
        token = (data.get("access_token") or "").strip()
        if not token or token.startswith("{"):
            return None
        return {
            "access_token": token,
            "account_name": data.get("account_name") or "云端账号",
            "uid": (data.get("uid") or "").strip() or None,
            "domain": (data.get("domain") or "www.codebuddy.cn").strip(),
            "enterprise_id": (data.get("enterprise_id") or "").strip() or None,
        }
    except Exception as e:
        log(f"[!] 读取 config.json 失败: {e}")
        return None


def load_credentials() -> dict | None:
    # 云端：只用 Secrets 注入的环境变量，绝不读本地文件/启动客户端
    if is_ci():
        creds = _creds_from_env()
        if creds:
            log(f"   使用环境变量 (账号: {creds['account_name']})")
        else:
            log("[x] 云端模式仅从环境变量读取凭证，请检查 Secrets")
        return creds

    # 本地：config.json → 环境变量 → 自动从本机登录态解密
    creds = _creds_from_config()
    if creds:
        log(f"   使用 config.json (账号: {creds['account_name']})")
        return creds

    creds = _creds_from_env()
    if creds:
        log(f"   使用环境变量 (账号: {creds['account_name']})")
        return creds

    if refresh_token_from_local():
        creds = _creds_from_config()
        if creds:
            log(f"   使用本机登录态（自动解密）(账号: {creds['account_name']})")
            return creds

    for auth_file, label in ((_WIN_AUTH_FILE, "Windows"), (_MAC_AUTH_FILE, "macOS")):
        data = _read_local_auth(auth_file)
        if not data:
            continue
        raw = data.get("auth", {}).get("accessToken")
        token = (raw or "").strip() if isinstance(raw, str) else ""
        if not token:
            continue
        account = data.get("account") or {}
        nickname = account.get("nickname")
        nickname = nickname.strip() if isinstance(nickname, str) else ""
        domain = (data.get("auth") or {}).get("domain")
        domain = domain.strip() if isinstance(domain, str) else ""
        creds = {
            "access_token": token,
            "account_name": nickname or f"{label}账号",
            "uid": (account.get("uid") or "").strip() or None,
            "domain": domain or "www.codebuddy.cn",
            "enterprise_id": (account.get("enterpriseId") or "").strip() or None,
        }
        log(f"   使用 {label} 本地 auth (账号: {creds['account_name']})")
        return creds

    log("[x] 未找到任何 token 来源")
    return None


def _build_headers(creds: dict) -> dict[str, str]:
    headers = {
        "Authorization": f"Bearer {creds['access_token']}",
        "Accept": "application/json",
        "Content-Type": "application/json",
        "User-Agent": "WorkBuddy-Checkin/3.0",
    }
    if creds.get("uid"):
        headers["X-User-Id"] = creds["uid"]
    if creds.get("domain"):
        headers["X-Domain"] = creds["domain"]
    eid = creds.get("enterprise_id")
    if eid:
        headers["X-Enterprise-Id"] = eid
        headers["X-Tenant-Id"] = eid
    return headers


def request(url, headers, method="GET", payload=None, retry=True):
    """带有限重试的请求；写操作靠服务端幂等。"""
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    attempt = 0
    while True:
        attempt += 1
        try:
            with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT) as resp:
                raw = resp.read().decode("utf-8", "replace")
                try:
                    return resp.status, json.loads(raw) if raw else {}
                except ValueError:
                    return resp.status, {"raw": raw[:300]}
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", "replace")
            try:
                parsed = json.loads(raw) if raw else {}
            except ValueError:
                parsed = {"raw": raw[:300]}
            if 300 <= e.code < 400 and attempt < MAX_RETRY:
                log(f"   · 收到 {e.code} 跳转，退避重试（{attempt}/{MAX_RETRY}）")
                time.sleep(2.0 * attempt)
                continue
            return e.code, parsed
        except Exception as e:
            if not retry or attempt >= MAX_RETRY:
                return CODE_NO_NETWORK, {"error": f"{type(e).__name__}: {e}"}
            log(f"   · 请求异常，退避重试（{attempt}/{MAX_RETRY}）")
            time.sleep(2.0)


def api_ok(code, body):
    return 200 <= code < 300 and (not isinstance(body, dict) or body.get("code", 0) == 0)


# ---------------------------------------------------------------- 签到

def _already_checked_in(code, body):
    if isinstance(body, dict):
        msg = str(body.get("msg") or "")
        if body.get("code") == 10001 or "已签" in msg:
            return True
    return False


def _fmt_already(status, via="今日已签过"):
    parts = []
    for label, key in (("今日 +%s", "today_credit"), ("连续 %s 天", "streak_days"),
                       ("累计 %s 积分", "total_credits")):
        if dig(status, key) is not None:
            parts.append(label % dig(status, key))
    return f"{via}（{'，'.join(parts)}）" if parts else via


def run_checkin(headers):
    """查状态 → 未签才领。返回 (ok, 汇报 dict)。"""
    scode, sbody = request(CHECKIN_STATUS_URL, headers, method="POST", payload={})
    log(f"  [签到-状态] HTTP {scode} {json.dumps(masked(sbody), ensure_ascii=False)}")
    if scode == CODE_NO_NETWORK:
        return False, {"result": "NETWORK", "report": "网络不可达，签到未完成"}
    if scode in (401, 403):
        return False, {"result": "AUTH", "report": f"认证被拒（HTTP {scode}）"}
    if not (200 <= scode < 300):
        return False, {"result": "ERROR", "report": f"状态接口异常（HTTP {scode}）"}

    status = unwrap(sbody)
    if dig(status, "active") is False:
        name = dig(status, "activity_name")
        return True, {"result": "INACTIVE", "report": "签到活动未开启" + (f"（{name}）" if name else "")}
    if dig(status, "today_checked_in") in (True, 1):
        return True, {"result": "ALREADY", "report": _fmt_already(status)}

    ccode, cbody = request(DAILY_CHECKIN_URL, headers, method="POST", payload={})
    log(f"  [签到-领取] HTTP {ccode} {json.dumps(masked(cbody), ensure_ascii=False)}")
    if ccode == CODE_NO_NETWORK:
        return False, {"result": "NETWORK", "report": "领取请求未送达，签到未完成"}
    if ccode in (401, 403):
        return False, {"result": "AUTH", "report": f"认证被拒（HTTP {ccode}）"}
    if _already_checked_in(ccode, cbody):
        _, fresh = request(CHECKIN_STATUS_URL, headers, method="POST", payload={})
        return True, {"result": "ALREADY", "report": _fmt_already(unwrap(fresh), via="今日已签过（服务端判定）")}

    d = unwrap(cbody)
    credit = dig(d, "credit") or dig(d, "today_credit") or dig(d, "points")
    if credit is not None:
        _, fresh = request(CHECKIN_STATUS_URL, headers, method="POST", payload={})
        s = unwrap(fresh)
        bonus = "，且为连签奖励日" if dig(s, "is_streak_day") else ""
        streak, cum = dig(s, "streak_days"), dig(s, "total_credits")
        tail = f"（连续 {streak} 天{'，累计 ' + str(cum) + ' 积分' if cum is not None else ''}）" if streak is not None else ""
        return True, {"result": "CLAIMED", "credit": credit,
                      "report": f"成功领取 {credit} 积分{bonus}{tail}"}

    if isinstance(cbody, dict) and ("code" in cbody or "msg" in cbody):
        return False, {"result": "ERROR", "report": f"领取失败：{cbody.get('msg') or cbody.get('code')}（HTTP {ccode}）"}
    return False, {"result": "UNKNOWN", "report": "未识别的领取返回"}


# ---------------------------------------------------------------- 猫猫旅行

def _fmt_eta(arrive_at, server_now):
    """秒级时间戳差 → 人类可读；数据缺失不编造。"""
    if arrive_at is None or server_now is None:
        return ""
    try:
        left = int(arrive_at) - int(server_now)
    except (TypeError, ValueError):
        return ""
    if left <= 0:
        return "，已到家待领"
    if left < 3600:
        return f"，约 {max(1, left // 60)} 分钟后到家"
    return f"，约 {left / 3600:.1f} 小时后到家"


def run_buddy(headers, do_depart: bool = True):
    """先领已到家的旅行积分，再判断是否派出新一趟。"""
    notes: list[str] = []
    try:
        scode, sbody = request(TRAVEL_BASE + "/status", headers, method="GET")
        log(f"  [猫猫-状态] HTTP {scode} {json.dumps(masked(sbody), ensure_ascii=False)}")
        if scode == CODE_NO_NETWORK:
            return {"result": "NETWORK", "report": "网络不可达，猫猫未处理"}
        if scode in (401, 403):
            return {"result": "AUTH", "report": f"猫猫认证被拒（HTTP {scode}）"}
        if not (200 <= scode < 300):
            return {"result": "ERROR", "report": f"旅行状态接口异常（HTTP {scode}）"}

        body = unwrap(sbody)
        travel = dig(body, "state")
        daily_limit = bool(dig(body, "daily_limit_reached"))

        # 1) 已到家 → 先领礼物
        if travel == "arrived":
            ccode, cbody = request(TRAVEL_BASE + "/claim", headers, method="POST",
                                   payload={"record_id": dig(body, "record_id")})
            log(f"  [猫猫-领礼物] HTTP {ccode} {json.dumps(masked(cbody), ensure_ascii=False)}")
            got = dig(unwrap(cbody), "reward_credit")
            if api_ok(ccode, cbody) and got is not None:
                notes.append(f"领旅行礼物 +{got} 积分")
                travel = "idle"
            else:
                return {"result": "ERROR", "report": f"领礼物失败：{dig(cbody, 'msg') or '未知'}（HTTP {ccode}）"}

        elif travel == "traveling":
            loc = dig(body, "location", "name") or "?"
            notes.append(f"旅行中（{loc}{_fmt_eta(dig(body, 'arrive_at'), dig(body, 'server_now'))}）")

        # 2) 在途中 → 不派出
        if travel == "traveling":
            return {"result": "IN_TRIP", "report": "；".join(notes) or "猫猫在旅行中，无需派出"}

        # 3) 空闲 → 视名额派出
        if travel == "idle":
            if daily_limit:
                return {"result": "LIMIT_REACHED", "report": "；".join(notes + ["今日旅行名额已用完，不再派出"])}
            if not do_depart:
                return {"result": "IDLE", "report": "；".join(notes + ["猫猫空闲（本次不派出）"])}

            kcode, kbody = request(TRAVEL_BASE + "/config", headers, method="GET")
            log(f"  [猫猫-目的地] HTTP {kcode} {json.dumps(masked(kbody), ensure_ascii=False)}")
            locs = dig(unwrap(kbody), "locations")
            if not locs or not isinstance(locs[0], dict):
                return {"result": "ERROR", "report": "未取到可派目的地"}
            loc = locs[0]
            dcode, dbody = request(TRAVEL_BASE + "/depart", headers, method="POST",
                                   payload={"location_id": loc.get("id")})
            log(f"  [猫猫-派出] HTTP {dcode} {json.dumps(masked(dbody), ensure_ascii=False)}")
            if 200 <= dcode < 300:
                depart = unwrap(dbody)
                name = dig(depart, "location", "name") or loc.get("name") or "?"
                dur = dig(depart, "duration_hours") or dig(depart, "location", "duration_hours")
                notes.append(f"已派猫猫去{name}{f'（约 {dur} 小时后回）' if dur else ''}")
                return {"result": "DEPARTED", "report": "；".join(notes)}
            msg = dig(unwrap(dbody), "msg") or dig(dbody, "msg") or ""
            if "limit" in str(msg).lower() or dcode == 429:
                return {"result": "LIMIT_REACHED", "report": "；".join(notes + ["今日旅行名额已用完，不再派出"])}
            return {"result": "ERROR", "report": f"派出失败：{msg or '未知'}（HTTP {dcode}）"}

        # 兜底：未知状态不做写操作，避免误派误领
        return {"result": "UNKNOWN_STATE", "report": f"未识别的旅行状态：{travel}"}
    except Exception as e:
        return {"result": "ERROR", "report": f"猫猫模块异常（{type(e).__name__}: {e}）"}


# ========================= Trae 签到模块（新增，原 WorkBuddy 功能完整保留） =========================
UG_HOST = "https://api.trae.cn"
OAUTH_HOST = "https://api.trae.com.cn"
EP_STATUS = UG_HOST + "/trae/api/v2/ug/checkin_credits/status"
EP_CLAIM = UG_HOST + "/trae/api/v2/ug/checkin_credits/claim"
EP_EXCHANGE_NEW = UG_HOST + "/trae/api/v3/oauth/ExchangeToken"
EP_EXCHANGE_OLD = OAUTH_HOST + "/cloudide/api/v3/trae/oauth/ExchangeToken"

CLIENT_ID_OLD = "en1oxy7wnw8j9n"
CLIENT_ID_DESKTOP = "ono9krqynydwx5"
IDE_VERSION = "1.107.1"
UA = "Trae/" + IDE_VERSION
REQ_BODY = '{"req_source": 1}'

AUTH_FAIL_CODES = (1001, 1002, 20405, 401, 403)
ALREADY_CODES = (9004, 9095)
RATE_CODE = 9074
RATE_HTTP = (429, 500, 502, 503, 504)
TIMEOUT = 30
DEVICE_RE = re.compile(r"^\d{12,20}$")
TOKEN_RE = re.compile(r"^[A-Za-z0-9._~+/-]+=*$")
BJ_TZ = timezone(timedelta(hours=8))

STORAGE_KEY = "iCubeAuthInfo://icube.cloudide"
SALT_A = bytes([82, 9, 106, 213, 48, 54, 165, 56, 191, 64, 163, 158, 129, 243, 215, 251,
                124, 227, 57, 130, 155, 47, 255, 135, 52, 142, 67, 68, 196, 222, 233, 203,
                84, 123, 148, 50, 166, 194, 35, 61, 238, 76, 149, 11, 66, 250, 195, 78,
                8, 46, 161, 102, 40, 217, 36, 178, 118, 91, 162, 73, 109, 139, 209, 37])
SALT_B = bytes([31, 221, 168, 51, 136, 7, 199, 49, 177, 18, 16, 89, 39, 128, 236, 95,
                96, 81, 127, 169, 25, 181, 74, 13, 45, 229, 122, 159, 147, 201, 156, 239,
                160, 224, 59, 77, 174, 42, 245, 176, 200, 235, 187, 60, 131, 83, 153, 97,
                23, 43, 4, 126, 186, 119, 214, 38, 225, 105, 20, 99, 85, 33, 12, 125])
SALT_AES = bytes(a ^ b for a, b in zip(SALT_A, SALT_B))


def mask(value) -> str:
    text = str(value or "")
    return text[:8] + "..." + text[-6:] if len(text) > 22 else (text or "-")


def today() -> str:
    return datetime.now(BJ_TZ).strftime("%Y-%m-%d")


# ------------------------------------------------------------------ AES-128-CBC（纯标准库）

def _gmul(a: int, b: int) -> int:
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def _build_sbox() -> list[int]:
    inv = [0] * 256
    for i in range(1, 256):
        for j in range(1, 256):
            if _gmul(i, j) == 1:
                inv[i] = j
                break
    box = [0] * 256
    for i in range(256):
        x, s = inv[i] if i else 0, inv[i] if i else 0
        for _ in range(4):
            x = ((x << 1) | (x >> 7)) & 0xFF
            s ^= x
        box[i] = s ^ 0x63
    return box


SBOX = _build_sbox()
INV_SBOX = [0] * 256
for _i, _v in enumerate(SBOX):
    INV_SBOX[_v] = _i
RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]


def _aes_expand(key: bytes) -> list[list[int]]:
    w = [list(key[i * 4:i * 4 + 4]) for i in range(4)]
    for i in range(4, 44):
        t = w[i - 1][:]
        if i % 4 == 0:
            t = [SBOX[b] for b in t[1:] + t[:1]]
            t[0] ^= RCON[i // 4 - 1]
        w.append([w[i - 4][j] ^ t[j] for j in range(4)])
    return w


def _round_key(w, r: int) -> list[int]:
    words = w[r * 4:r * 4 + 4]
    return [words[c][k] for c in range(4) for k in range(4)]


def _inv_shift(s: list[int]) -> list[int]:
    return [s[0], s[13], s[10], s[7], s[4], s[1], s[14], s[11],
            s[8], s[5], s[2], s[15], s[12], s[9], s[6], s[3]]


def _inv_mix(s: list[int]) -> list[int]:
    out = []
    for c in range(4):
        a = s[c * 4:c * 4 + 4]
        out += [_gmul(a[0], 14) ^ _gmul(a[1], 11) ^ _gmul(a[2], 13) ^ _gmul(a[3], 9),
                _gmul(a[0], 9) ^ _gmul(a[1], 14) ^ _gmul(a[2], 11) ^ _gmul(a[3], 13),
                _gmul(a[0], 13) ^ _gmul(a[1], 9) ^ _gmul(a[2], 14) ^ _gmul(a[3], 11),
                _gmul(a[0], 11) ^ _gmul(a[1], 13) ^ _gmul(a[2], 9) ^ _gmul(a[3], 14)]
    return out


def aes128_cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    w = _aes_expand(key)
    out, prev = bytearray(), list(iv)
    for off in range(0, len(data), 16):
        block = list(data[off:off + 16])
        if len(block) != 16:
            raise ValueError("密文长度不是 16 的倍数")
        s = [a ^ b for a, b in zip(block, _round_key(w, 10))]
        for r in range(9, 0, -1):
            s = _inv_shift(s)
            s = [INV_SBOX[b] for b in s]
            s = [a ^ b for a, b in zip(s, _round_key(w, r))]
            s = _inv_mix(s)
        s = _inv_shift(s)
        s = [INV_SBOX[b] for b in s]
        s = [a ^ b for a, b in zip(s, _round_key(w, 0))]
        out.extend(a ^ b for a, b in zip(s, prev))
        prev = block
    return bytes(out)


def decrypt_storage_value(value: str) -> str:
    """解 Trae storage.json 里的 tc 信封（AES-128-CBC + SHA512 校验）。"""
    buf = base64.b64decode(value.strip())
    if len(buf) < 38:
        raise ValueError("凭据信封过短")
    header = buf[:6]
    if header == bytes([18, 57, 32, 32, 2, 3]):
        raise ValueError("AES_PRIVATE 信封不支持，请改用 refreshToken 方式配置")
    if header != bytes([0x74, 0x63, 0x05, 0x10, 0, 0]):
        raise ValueError("未知信封类型: " + header.hex())
    digest = hashlib.sha512(buf[6:38]).digest()
    final = hashlib.sha512(digest + SALT_AES).digest()
    plain = aes128_cbc_decrypt(final[:16], final[16:32], buf[38:])[64:]
    pad = plain[-1] if plain else 0
    if 1 <= pad <= 16:
        plain = plain[:-pad]
    else:
        plain = plain.rstrip(b"\x00").rstrip()
    return plain.decode("utf-8", "replace")


# ------------------------------------------------------------------ 本机凭据

def storage_paths():
    override = os.getenv("TRAE_STORAGE_PATH", "").strip()
    if override:
        if os.path.isfile(override):
            yield override
        return
    home = os.path.expanduser("~")
    appdata = os.getenv("APPDATA") or os.path.join(home, "AppData", "Roaming")
    names = ("Trae CN", "TRAE SOLO CN", "TRAE SOLO", "Trae")
    sub = ("User", "globalStorage", "storage.json")
    for base in (appdata, os.path.join(home, "Library", "Application Support"),
                 home, os.path.join(home, ".config")):
        for name in names + (".trae-cn", ".trae"):
            p = os.path.join(base, name, *sub)
            if os.path.isfile(p):
                yield p


def valid_device_id(value) -> bool:
    return bool(DEVICE_RE.match(str(value or "").strip()))


def device_id_in(storage: dict) -> str:
    prefix = "iCubeAuthInfo://icube-dc:"
    for key, value in storage.items():
        if key.startswith(prefix) and valid_device_id(key[len(prefix):]):
            return key[len(prefix):].strip()
        if key.rstrip(":") == "iCubeAuthInfo://icube-dc" and valid_device_id(value):
            return str(value).strip()
    return ""


def parse_auth(value: str) -> dict:
    text = value.strip()
    if not text.startswith("{"):
        text = decrypt_storage_value(text)
    return json.loads(text)


def local_account():
    """从本机 storage.json 解出账号、设备号和续期所需的设备密钥。"""
    for path in storage_paths():
        try:
            storage = json.loads(Path(path).read_text(encoding="utf-8"))
        except Exception as e:
            log(f"  · 读取 {path} 失败：{e}")
            continue
        enc = storage.get(STORAGE_KEY)
        did = device_id_in(storage)
        if not enc:
            log(f"  · {path} 没有 {STORAGE_KEY}，跳过")
            continue
        try:
            auth = parse_auth(enc)
        except Exception as e:
            log(f"  · {path} 凭据解密失败：{e}")
            continue
        token = str(auth.get("token") or "").strip()
        refresh = str(auth.get("refreshToken") or "").strip()
        if not (token or refresh):
            continue
        keys = None
        if did:
            dev_enc = storage.get(f"iCubeAuthInfo://icube-dc:{did}")
            if dev_enc:
                try:
                    dev = json.loads(decrypt_storage_value(dev_enc.strip()))
                    priv = str(dev.get("privateKeyPEM") or "").replace("\\n", "\n").strip()
                    pub = str(dev.get("publicKeyPEM") or "").replace("\\n", "\n").strip()
                    if priv and pub:
                        keys = {"deviceId": did, "privateKeyPem": priv, "publicKeyPem": pub,
                                "machineId": str(storage.get("telemetry.machineId") or "").strip()}
                except Exception:
                    pass
        return {
            "accessToken": token, "refreshToken": refresh,
            "uid": str(auth.get("userId") or "").strip(),
            "name": str(auth.get("nickname") or "").strip() or "本地账号",
            "deviceId": did, "_keys": keys, "_local": True,
            "expiredAt": str(auth.get("expiredAt") or "").strip(),
            "_source": path,
        }
    return None


# ------------------------------------------------------------------ ECDSA P-256 设备证明

P256_P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
P256_A = P256_P - 3
P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
P256_GX = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296
P256_GY = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5


def _der_tlv(buf: bytes, i: int):
    tag, i = buf[i], i + 1
    length, i = buf[i], i + 1
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(buf[i:i + n], "big")
        i += n
    return tag, buf[i:i + length], i + length


def ec_private_scalar(pem: str) -> int:
    body = base64.b64decode("".join(l.strip() for l in pem.splitlines() if "---" not in l))
    try:
        _, outer, _ = _der_tlv(body, 0)
        i = 0
        _, _, i = _der_tlv(outer, i)
        _, _, i = _der_tlv(outer, i)
        _, octets, i = _der_tlv(outer, i)
        _, inner, _ = _der_tlv(octets, 0)
        j = 0
        _, _, j = _der_tlv(inner, j)
        _, scalar, j = _der_tlv(inner, j)
        return int.from_bytes(scalar, "big")
    except Exception:
        _, outer, _ = _der_tlv(body, 0)
        i = 0
        _, _, i = _der_tlv(outer, i)
        _, scalar, i = _der_tlv(outer, i)
        return int.from_bytes(scalar, "big")


def _ec_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % P256_P == 0:
        return None
    if p1 == p2:
        lam = (3 * x1 * x1 + P256_A) * pow(2 * y1, -1, P256_P) % P256_P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, P256_P) % P256_P
    x3 = (lam * lam - x1 - x2) % P256_P
    return x3, (lam * (x1 - x3) - y1) % P256_P


def _ec_mul(k: int, point):
    result = None
    while k:
        if k & 1:
            result = _ec_add(result, point)
        point = _ec_add(point, point)
        k >>= 1
    return result


def _der_sig(r: int, s: int) -> bytes:
    def enc(x: int) -> bytes:
        b = x.to_bytes(32, "big").lstrip(b"\x00") or b"\x00"
        if b[0] & 0x80:
            b = b"\x00" + b
        return b"\x02" + bytes([len(b)]) + b
    payload = enc(r) + enc(s)
    return b"\x30" + bytes([len(payload)]) + payload


def ec_sign(pem: str, data: bytes) -> str:
    d = ec_private_scalar(pem)
    z = int.from_bytes(hashlib.sha256(data).digest(), "big")
    while True:
        k = int.from_bytes(os.urandom(32), "big") % (P256_N - 1) + 1
        x1, _ = _ec_mul(k, (P256_GX, P256_GY))
        r = x1 % P256_N
        if not r:
            continue
        s = (pow(k, -1, P256_N) * (z + r * d)) % P256_N
        if not s:
            continue
        if s > P256_N // 2:
            s = P256_N - s
        return base64.b64encode(_der_sig(r, s)).decode("ascii")


def device_proof(path: str, refresh: str, keys: dict, client_id: str, platform_code: str):
    ts = int(time.time())
    nonce = os.urandom(16).hex()
    canonical = "\n".join(["POST", path, client_id, refresh, str(ts), nonce])
    proof = {"Timestamp": ts, "Nonce": nonce,
             "Signature": ec_sign(keys["privateKeyPem"], canonical.encode("utf-8"))}
    info = {"DeviceID": keys.get("deviceId") or "", "MachineID": keys.get("machineId") or "",
            "PlatformCode": platform_code, "DeviceType": "PC",
            "DeviceName": os.getenv("TRAE_DEVICE_NAME", "").strip() or platform.node() or "PC",
            "DeviceModel": os.getenv("TRAE_DEVICE_MODEL", "").strip(),
            "ClientVersion": IDE_VERSION, "DevicePublicKey": keys["publicKeyPem"],
            "DeviceBrand": os.getenv("TRAE_DEVICE_BRAND", "").strip(), "DeviceCPU": "",
            "OSInfo": platform.system() or "Windows", "OSVersion": platform.release() or ""}
    return proof, info


# ------------------------------------------------------------------ 缓存 / 状态 / HTTP

def _load_json(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_json(path: Path, data: dict) -> None:
    try:
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, path)
    except Exception as e:
        log(f"  · 写入 {path.name} 失败：{e}")


def load_state() -> dict:
    state = _load_json(STATE_FILE)
    if state.get("date") != today():
        state = {"date": today(), "done": {}, "cooldown": {}}
    state.setdefault("done", {})
    state.setdefault("cooldown", {})
    return state


def apply_cache(acc: dict) -> None:
    cache = _load_json(CACHE_FILE)
    if not cache:
        return
    uid = str(acc.get("uid") or "").strip()
    if not uid:
        return
    rec = cache.get(uid)
    if not isinstance(rec, dict) or not rec.get("accessToken"):
        return
    if int(rec.get("expiresAt") or 0) >= jwt_exp(acc.get("accessToken") or ""):
        acc["accessToken"] = rec["accessToken"]
        if rec.get("refreshToken"):
            acc["refreshToken"] = rec["refreshToken"]
        log(f"  · 使用缓存中续期后的 token（{mask(acc['accessToken'])}）")


def save_token(acc: dict) -> None:
    uid = str(acc.get("uid") or "").strip()
    if not uid or not acc.get("accessToken"):
        return
    cache = _load_json(CACHE_FILE)
    cache[uid] = {"accessToken": acc["accessToken"], "refreshToken": acc.get("refreshToken") or "",
                  "expiresAt": jwt_exp(acc["accessToken"]), "updatedAt": int(time.time())}
    _save_json(CACHE_FILE, cache)


def jwt_exp(token: str) -> int:
    try:
        part = token.split(".")[1]
        payload = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
        for key in ("exp", "TokenExpireAt", "tokenExpireAt"):
            raw = payload.get(key)
            if raw in (None, ""):
                continue
            value = float(str(raw).strip())
            return int(value / 1000 if value > 10 ** 11 else value)
    except Exception:
        pass
    return 0


def jwt_uid(token: str) -> str:
    try:
        part = token.split(".")[1]
        payload = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
        return str((payload.get("data") or {}).get("id") or "")
    except Exception:
        return ""


_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def post_json(url: str, headers: dict, body: str = REQ_BODY, timeout: int = TIMEOUT):
    req = urllib.request.Request(url, data=body.encode("utf-8"), headers=headers, method="POST")
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except Exception as e:
        return -1, f"{type(e).__name__}: {e}"


# ------------------------------------------------------------------ Token 续期

def refresh(acc: dict) -> bool:
    refresh_token = str(acc.get("refreshToken") or "").strip()
    if not refresh_token:
        log("  · 没有 refreshToken，无法自动续期")
        return False
    keys = acc.get("_keys") if acc.get("_local") else None
    if not (keys and keys.get("privateKeyPem") and keys.get("publicKeyPem")):
        keys = None
    status, text = -1, ""
    if keys:
        path = "/trae/api/v3/oauth/ExchangeToken"
        combos = [(CLIENT_ID_DESKTOP, "IDE_PC"), (CLIENT_ID_OLD, "IDE_PC"), (CLIENT_ID_OLD, "SOLO_PC")]
        for cid, pcode in combos:
            try:
                proof, info = device_proof(path, refresh_token, keys, cid, pcode)
            except Exception as e:
                log(f"  · 设备签名失败：{e}")
                return False
            payload = json.dumps({"ClientID": cid, "ClientSecret": "", "RefreshToken": refresh_token,
                                  "DeviceInfo": info, "DeviceProof": proof, "IDEVersion": IDE_VERSION})
            status, text = post_json(EP_EXCHANGE_NEW,
                                     {"Content-Type": "application/json", "x-cloudide-token": ""}, payload)
            if 200 <= status < 400:
                break
            log(f"  · 续期 {cid}/{pcode} 失败（HTTP {status} {text[:120]}）")
            if "10101" not in text and "20403" not in text:
                break
    else:
        payload = json.dumps({"ClientID": CLIENT_ID_OLD, "RefreshToken": refresh_token,
                              "ClientSecret": "-", "UserID": ""})
        status, text = post_json(EP_EXCHANGE_OLD, {"Content-Type": "application/json",
                                                    "Accept": "application/json", "User-Agent": UA}, payload)
    try:
        result = json.loads(text)["Result"]
        token, new_refresh = result.get("Token"), result.get("RefreshToken")
        if not token:
            raise ValueError("响应里没有 Token")
    except Exception as e:
        log(f"  · 续期解析失败：{e} / {text[:120]}")
        return False
    acc["accessToken"] = token
    if new_refresh:
        acc["refreshToken"] = new_refresh
    acc["uid"] = acc.get("uid") or jwt_uid(token)
    save_token(acc)
    log(f"  · token 已续期并写入缓存（{mask(token)}）")
    return True


def ensure_token(acc: dict) -> bool:
    exp = jwt_exp(acc.get("accessToken") or "")
    if exp and exp - int(time.time()) > 300:
        return True
    if exp:
        log("  · accessToken 已过期或即将过期，尝试续期…")
    return refresh(acc)


# ------------------------------------------------------------------ 签到

def headers_for(acc: dict) -> dict:
    headers = {
        "Authorization": "Cloud-IDE-JWT " + acc["accessToken"],
        "X-User-Region": "CN",
        "User-Agent": UA,
        "Content-Type": "application/json",
        "Accept": "*/*",
    }
    did = str(acc.get("deviceId") or "").strip()
    if did:
        headers["x-device-id"] = did          # 只能发小写这一个头
    headers["x-device-type"] = platform.system() or "Windows"
    headers["x-os-version"] = platform.version() or "10.0.19045"
    headers["x-app-version"] = IDE_VERSION
    return headers


def status_of(acc: dict):
    status, text = post_json(EP_STATUS, headers_for(acc))
    try:
        data = json.loads(text)
    except Exception:
        return {"ok": None, "code": -1, "raw": text[:120]}
    if isinstance(data.get("data"), dict) and "checked_in" not in data:
        data = dict(data, **data["data"])
    code = data.get("code", -1)
    if status < 0 or status >= 400:
        return {"ok": None, "code": code, "raw": text[:120]}
    credits = data.get("credits")
    if not isinstance(credits, (int, float)) or credits <= 0:
        credits = data.get("extra_credits")
    return {"ok": bool(data.get("checked_in", False)), "code": code,
            "credits": credits if isinstance(credits, (int, float)) else None,
            "enable": data.get("enable"), "raw": text[:120]}


def claim_once(acc: dict):
    status, text = post_json(EP_CLAIM, headers_for(acc))
    try:
        data = json.loads(text)
    except Exception:
        return status, -1, text[:120], None
    points = (data.get("data") or {}).get("points") if isinstance(data.get("data"), dict) else None
    return status, data.get("code", -1), data.get("message") or text[:120], points


def device_id_for(acc: dict, local: dict | None) -> str:
    for value in (acc.get("deviceId"), local.get("deviceId") if local else ""):
        if valid_device_id(value):
            return str(value).strip()
    seed = str(acc.get("uid") or acc.get("refreshToken") or "trae").strip()
    digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()
    return str(int(digest[:16], 16) % (10 ** 16)).zfill(16)


def cooldown_left(key: str, state: dict) -> int:
    try:
        until = time.mktime(time.strptime(state["cooldown"][key], "%Y-%m-%d %H:%M"))
        return max(0, int(until - time.time()))
    except Exception:
        return 0


def set_cooldown(key: str, state: dict, minutes: int) -> None:
    state["cooldown"][key] = time.strftime("%Y-%m-%d %H:%M",
                                           time.localtime(time.time() + minutes * 60))
    _save_json(STATE_FILE, state)


def run_one(acc: dict, local: dict | None, state: dict, force: bool = False,
            status_only: bool = False) -> dict:
    name = str(acc.get("name") or acc.get("uid") or "账号")
    uid = str(acc.get("uid") or jwt_uid(acc.get("accessToken") or "") or name).strip()
    key = uid or name
    result = {"name": name, "uid": uid, "status": "失败", "detail": ""}
    apply_cache(acc)

    left = cooldown_left(key, state)
    if left and not force and not status_only:
        result.update(status="待重试", detail=f"9074 冷却中，剩余 {left} 分钟")
        return result
    if not force and not status_only and key in state["done"]:
        cached = state["done"][key]
        result.update(status=cached.get("status", "已签到"),
                      detail=(cached.get("detail") or "今日已签到") + "（当日状态文件，未发请求）")
        return result

    acc["deviceId"] = device_id_for(acc, local)
    log(f"  · 账号 {name}  设备号 {acc['deviceId']}")
    if not ensure_token(acc):
        result.update(status="凭证失效", detail="accessToken 不可用且续期失败，请重新登录 Trae")
        return result

    info = status_of(acc)
    if info["code"] in AUTH_FAIL_CODES and acc.get("refreshToken"):
        log("  · 状态查询鉴权失败，续期后重试一次…")
        if refresh(acc):
            info = status_of(acc)
    if info["ok"] is None:
        result.update(status="待重试", detail=f"状态查询未完成：{info['raw']}")
        return result
    if status_only:
        result.update(status="今日已签" if info["ok"] else "今日未签",
                      detail=f"积分 {info.get('credits', '-')}（只读查询）")
        return result
    if info["ok"]:
        result.update(status="已签到", detail=f"今日已签过，积分 {info.get('credits', '-')}")
        state["done"][key] = result | {"at": today()}
        _save_json(STATE_FILE, state)
        return result
    if info["code"] in AUTH_FAIL_CODES:
        result.update(status="鉴权失败", detail="token 无效且自动续期失败")
        return result
    if info.get("enable") is False:
        result.update(status="未开放", detail="服务端返回 enable=false，未开放签到")
        state["done"][key] = result | {"at": today()}
        _save_json(STATE_FILE, state)
        return result

    http, code, message, points = claim_once(acc)
    if code in AUTH_FAIL_CODES and acc.get("refreshToken") and refresh(acc):
        http, code, message, points = claim_once(acc)

    if code == 0:
        after = status_of(acc)
        if after["ok"] is not True:
            result.update(status="待确认", detail=f"claim 返回成功但回查未确认（{after['raw']}），下轮重试")
            set_cooldown(key, state, int(os.getenv("TRAE_COOLDOWN_MIN", "30")))
            return result
        result.update(status="签到成功",
                      detail=f"本次 +{points if points is not None else info.get('credits', '?')} 积分，"
                             f"当前 {after.get('credits', '-')}")
    elif code in ALREADY_CODES:
        result.update(status="已签到", detail=f"今日已签到（服务端 code={code}）")
    elif code == RATE_CODE or http in RATE_HTTP:
        minutes = int(os.getenv("TRAE_COOLDOWN_MIN", "30"))
        set_cooldown(key, state, minutes)
        result.update(status="待重试", detail=f"参与用户太多（code={code}），{minutes} 分钟后由下一轮补签")
    else:
        result.update(status="失败", detail=f"code={code}: {message}（HTTP {http}）")

    if result["status"] in ("签到成功", "已签到"):
        state["done"][key] = result | {"at": today()}
        _save_json(STATE_FILE, state)
    return result


# ------------------------------------------------------------------ 账号来源

def env_accounts():
    raw = os.getenv("TRAE_ACCOUNTS", "").strip()
    accounts = []
    if raw:
        try:
            items = json.loads(raw)
            if isinstance(items, list):
                for item in items:
                    if isinstance(item, dict) and (item.get("refreshToken") or item.get("accessToken")):
                        accounts.append({"accessToken": str(item.get("accessToken") or "").strip(),
                                         "refreshToken": str(item.get("refreshToken") or "").strip(),
                                         "uid": str(item.get("uid") or "").strip(),
                                         "name": str(item.get("name") or "环境变量账号").strip(),
                                         "deviceId": str(item.get("deviceId") or "").strip(),
                                         "_local": False})
        except Exception as e:
            log(f"[!] TRAE_ACCOUNTS 解析失败：{e}")
    if not accounts:
        refresh_token = os.getenv("TRAE_REFRESH_TOKEN", "").strip()
        access_token = os.getenv("TRAE_ACCESS_TOKEN", "").strip()
        if refresh_token or access_token:
            accounts.append({"accessToken": access_token, "refreshToken": refresh_token,
                             "uid": os.getenv("TRAE_UID", "").strip(),
                             "name": os.getenv("TRAE_NAME", "环境变量账号").strip(),
                             "deviceId": os.getenv("TRAE_DEVICE_ID", "").strip(), "_local": False})
    return accounts


def config_account():
    """兼容可选 config.json；只认含 refresh_token 的 Trae 配置，忽略旧 WorkBuddy 文件。"""
    path = HERE / "config.json"
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not data.get("refresh_token"):
            return None
        return {"accessToken": str(data.get("access_token") or "").strip(),
                "refreshToken": str(data["refresh_token"]).strip(),
                "uid": str(data.get("uid") or "").strip(),
                "name": str(data.get("name") or "config 账号").strip(),
                "deviceId": str(data.get("device_id") or "").strip(), "_local": False}
    except Exception as e:
        log(f"[!] config.json 读取失败：{e}")
        return None



# ---------------------------------------------------------------- 主流程

def run_workbuddy(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    log("=" * 56)
    log(f"  WorkBuddy 每日签到 + 猫猫旅行 --- {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    log(f"  模式：{'云端 (Secrets)' if is_ci() else '本地 (自动解密)'}")
    log("=" * 56)

    if "--refresh" in argv:
        log("仅刷新 token（不执行签到）…")
        return 0 if refresh_token_from_local() else 1

    log("步骤 1/3: 获取凭证...")
    creds = load_credentials()
    if not creds:
        return 1
    headers = _build_headers(creds)

    log("步骤 2/3: 签到领积分...")
    checkin_ok, checkin = run_checkin(headers)
    if not checkin_ok and checkin.get("result") == "AUTH" and not is_ci():
        log("   · 认证失效，自动从本机登录态刷新 token 并重试一次…")
        fresh = refresh_token_from_local()
        if fresh and fresh != creds.get("access_token"):
            creds["access_token"] = fresh
            headers = _build_headers(creds)
            checkin_ok, checkin = run_checkin(headers)
        else:
            log("   · 本机登录态中的凭证与当前相同，需重新登录一次 WorkBuddy 以续期")
    log(f"  → {checkin['report']}")

    log("步骤 3/3: 猫猫旅行...")
    do_depart = (os.environ.get("WORKBUDDY_NO_DEPART", "").strip() not in ("1", "true", "yes")
                 and "--no-depart" not in argv)
    try:
        buddy = run_buddy(headers, do_depart=do_depart)
    except Exception as e:
        buddy = {"result": "ERROR", "report": f"猫猫模块异常（{type(e).__name__}: {e}）"}
    log(f"  → {buddy.get('report', '')}")

    log("-" * 56)
    log(f"结论：签到{'成功' if checkin_ok else '失败'} ｜ 猫猫：{buddy.get('result')}")
    log(f"      签到：{checkin['report']}")
    log(f"      猫猫：{buddy.get('report', '')}")
    log("-" * 56)

    # 整体成败只看签到：猫猫失败不污染签到结论
    return 0 if checkin_ok else 1


def run_trae(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    force = "--force" in argv
    status_only = "--status" in argv
    log("=" * 58)
    log("  Trae 每日自动签到（本地直读登录态，无需打开客户端）")
    log("=" * 58)

    local = local_account()
    accounts = env_accounts()
    if accounts:
        log(f"  凭证来源：环境变量 / TRAE_ACCOUNTS（{len(accounts)} 个账号）")
    else:
        cfg = config_account()
        if cfg:
            accounts = [cfg]
            log("  凭证来源：config.json")
        elif local:
            accounts = [local]
            log(f"  凭证来源：本机 {local['_source']}")
        else:
            if is_ci():
                log("[跳过] 云端未配置 Trae Secrets，按文档跳过 Trae 签到（不计为失败）")
                return 2
            log("[x] 未找到任何可用凭证。请先在 Trae 客户端登录一次，或设置 TRAE_REFRESH_TOKEN。")
            return 1

    state = load_state()
    results = []
    for acc in accounts:
        try:
            for other in accounts:
                if other is not acc and other.get("_local"):
                    local = other
            results.append(run_one(acc, local, state, force=force, status_only=status_only))
        except Exception as e:
            results.append({"name": str(acc.get("name") or "账号"), "status": "异常",
                            "detail": f"{type(e).__name__}: {e}"})

    log("-" * 58)
    for r in results:
        log(f"  [{r['status']}] {r['name']}：{r['detail']}")
    ok = sum(1 for r in results if r["status"] in ("签到成功", "已签到", "今日已签", "今日未签", "未开放"))
    log(f"  合计：{ok}/{len(results)} 完成")
    log("-" * 58)
    return 0 if ok else 1



def main(argv=None) -> int:
    """一条命令跑完 WorkBuddy 签到/猫猫旅行 + Trae 签到；任一模块异常不影响另一模块。"""
    argv = list(sys.argv[1:] if argv is None else argv)
    log("=" * 56)
    log(f"  WorkBuddy + Trae 每日签到 --- {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    log(f"  模式：{'云端 (Secrets)' if is_ci() else '本地 (自动解密)'}")
    log("=" * 56)

    if "--refresh" in argv:
        log("仅刷新 WorkBuddy token（不执行签到）…")
        return 0 if refresh_token_from_local() else 1

    wb_ok = False
    try:
        wb_ok = run_workbuddy(argv) == 0
    except Exception as e:
        log(f"[!] WorkBuddy 模块异常：{type(e).__name__}: {e}")

    tr_rc = 1
    try:
        tr_rc = run_trae(argv)
    except Exception as e:
        log(f"[!] Trae 模块异常：{type(e).__name__}: {e}")
    tr_ok, tr_skipped = tr_rc == 0, tr_rc == 2

    log("-" * 56)
    log(f"总结论：WorkBuddy {'成功' if wb_ok else '失败'} ｜ "
        f"Trae {'成功' if tr_ok else '跳过' if tr_skipped else '失败'}")
    log("-" * 56)
    return 0 if wb_ok and (tr_ok or tr_skipped) else 1


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    sys.exit(main())
