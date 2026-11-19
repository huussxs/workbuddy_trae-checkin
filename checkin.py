#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
WorkBuddy 每日自动签到 + 派猫猫旅行并领回礼物（单文件版）。

本地：直接 `python checkin.py` 即可。脚本会自行从本机登录态解密出明文 token
      （以无窗口的 Node 子进程调用客户端自带运行时，不需要打开/登录 WorkBuddy），
      遇到 401 自动刷新并重试，无需任何前置手动步骤。
      `python checkin.py --refresh` 可只刷新 token 不执行签到。
云端：GitHub Actions 只认环境变量 Secrets，绝不读取本机登录态或启动客户端。

设计要点：
  1. 一次运行做两件事：签到领积分、猫猫旅行领礼物/派出；
  2. 幂等：先查状态，已签不重领、在途中不重派；
  3. 失败隔离：猫猫模块任何异常都不影响签到结论；
  4. token 只在内存与 config.json 中流转，日志脱敏，不落命令行。
纯标准库，零第三方依赖。
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime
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


# ---------------------------------------------------------------- 主流程

def main(argv: list[str] | None = None) -> int:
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


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    sys.exit(main())
