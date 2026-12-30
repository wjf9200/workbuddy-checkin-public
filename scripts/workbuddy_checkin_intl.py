#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""WorkBuddy 国际版（WorkBuddy AI，域名 www.workbuddy.ai）每日自动签到 · GitHub Actions 云端版。

与国内版（workbuddy_checkin.py / run_growth_ci.py）相互独立：
  - 国际版后端没有成长中心 / 小小熊旅行，故只做签到状态查询与每日领取；
  - 凭据走独立 Secret：WB_INTL_REFRESH_TOKEN（长效令牌）、WB_INTL_DOMAIN（默认 www.workbuddy.ai）、
    可选 WB_INTL_UID（缺省时从接口令牌 JWT 的 sub 解析）。

流程：
  1. 长效令牌 POST https://{domain}/v2/plugin/auth/token/refresh 换取新鲜接口令牌；
  2. POST https://{domain}/v2/billing/meter/checkin-activity-status 查询今日状态；
  3. 未签到则 POST https://{domain}/v2/billing/meter/daily-checkin 领取（接口幂等）；
  4. 输出严格白名单脱敏 JSON，绝不打印任何令牌明文 / 片段。

用法：
  python scripts/workbuddy_checkin_intl.py --diagnose   # 只读自检
  python scripts/workbuddy_checkin_intl.py --check-only # 只查状态
  python scripts/workbuddy_checkin_intl.py              # 查 + 未签则领
"""

import argparse
import base64
import json
import os
import sys
import time
import urllib.error
import urllib.request

VERSION = "1.0.0-ci"
DEFAULT_DOMAIN = "www.workbuddy.ai"
REFRESH_PATH = "/v2/plugin/auth/token/refresh"
STATUS_PATH = "/v2/billing/meter/checkin-activity-status"
CHECKIN_PATH = "/v2/billing/meter/daily-checkin"
HTTP_TIMEOUT = 15
USER_AGENT = "WorkBuddy"


def _env_cred():
    rt = (os.environ.get("WB_INTL_REFRESH_TOKEN")
          or os.environ.get("WB_REFRESH_TOKEN") or "").strip()
    domain = (os.environ.get("WB_INTL_DOMAIN")
              or os.environ.get("WB_DOMAIN") or DEFAULT_DOMAIN).strip()
    domain = domain.replace("https://", "").replace("http://", "").strip("/") or DEFAULT_DOMAIN
    uid = (os.environ.get("WB_INTL_UID") or "").strip()
    return rt, domain, uid


def _mask(value):
    """只报存在性与长度，不回显任何字符。"""
    if not value:
        return "<empty>"
    return "<已配置，长度 %d，不回显片段>" % len(value)


def _looks_like_envelope(value):
    s = (value or "").strip()
    return s.startswith("{") and "$wbEncrypted" in s


def _http_json(url, headers, payload):
    data = json.dumps(payload if payload is not None else {}).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST")
    for key, value in headers.items():
        req.add_header(key, value)
    try:
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as resp:
            raw = resp.read().decode("utf-8", "replace")
            code = resp.getcode()
    except urllib.error.HTTPError as e:
        code = e.code
        try:
            raw = e.read().decode("utf-8", "replace")
        except Exception:
            raw = ""
    except urllib.error.URLError as e:
        return -1, None, "网络错误: %s" % (e.reason,)
    except Exception as e:
        return -1, None, "异常: %s" % str(e)[:120]
    try:
        body = json.loads(raw)
    except Exception:
        body = None
    return code, body, None


def refresh_access_token(rt, domain):
    """长效令牌换接口令牌，返回 (access_token, new_refresh_token, err)。"""
    url = "https://%s%s" % (domain, REFRESH_PATH)
    headers = {
        "Content-Type": "application/json",
        "X-Refresh-Token": rt,
        "X-Auth-Refresh-Source": "plugin",
        "X-Domain": domain,
        "User-Agent": USER_AGENT,
    }
    code, body, err = _http_json(url, headers, {})
    if err:
        return None, None, err
    if not isinstance(body, dict) or body.get("code") != 0 or not isinstance(body.get("data"), dict):
        msg = body.get("msg") if isinstance(body, dict) else "HTTP %s" % code
        return None, None, "HTTP %s %s" % (code, msg)
    data = body["data"]
    at = data.get("accessToken") or ""
    new_rt = data.get("refreshToken") or ""
    if not at:
        return None, None, "刷新应答缺少 accessToken"
    return at, new_rt, None


def _jwt_uid(token):
    parts = (token or "").split(".")
    if len(parts) < 2:
        return ""
    seg = parts[1]
    try:
        payload = json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)).decode("utf-8", "replace"))
    except Exception:
        return ""
    if isinstance(payload, dict):
        sub = payload.get("sub")
        if isinstance(sub, str):
            return sub.strip()
    return ""


def _api_headers(token, uid, domain):
    return {
        "Accept": "application/json",
        "Authorization": "Bearer %s" % token,
        "Content-Type": "application/json",
        "X-User-Id": uid,
        "X-Domain": domain,
        "User-Agent": USER_AGENT,
    }


def _note_metrics(data):
    """只取白名单数值字段。"""
    if not isinstance(data, dict):
        return {}
    out = {}
    for key in ("daily_credit", "today_credit", "streak_days", "cumulative_days",
                "total_credits", "tomorrow_credit", "today_checked_in"):
        if key in data:
            out[key] = data[key]
    return out


def _query_status(token, uid, domain):
    code, body, err = _http_json("https://%s%s" % (domain, STATUS_PATH),
                                 _api_headers(token, uid, domain), {})
    if err:
        return None, err
    if code != 200 or not isinstance(body, dict) or body.get("code") != 0:
        msg = body.get("msg") if isinstance(body, dict) else ""
        return None, "状态查询失败：HTTP %s %s" % (code, msg or "")
    data = body.get("data") if isinstance(body.get("data"), dict) else {}
    return data, None


def _claim(token, uid, domain):
    """返回 (claimed, credit, err, already)。"""
    code, body, err = _http_json("https://%s%s" % (domain, CHECKIN_PATH),
                                 _api_headers(token, uid, domain), {})
    if err:
        return False, 0, err, False
    msg = (body.get("msg") or "") if isinstance(body, dict) else ""
    if isinstance(body, dict) and body.get("code") not in (0, None) and (
            body.get("code") == 10001 or "已签到" in msg):
        return False, 0, None, True
    if 200 <= code < 300 and (not isinstance(body, dict) or body.get("code") in (0, None)):
        data = body.get("data") if isinstance(body, dict) and isinstance(body.get("data"), dict) else {}
        credit = None
        for src in (data, body if isinstance(body, dict) else {}):
            for key in ("credit", "today_credit", "daily_credit"):
                if isinstance(src.get(key), (int, float)):
                    credit = src.get(key)
                    break
            if credit is not None:
                break
        if credit is None:
            credit = 0
        return True, credit, None, False
    return False, 0, "领取失败：HTTP %s %s" % (code, msg or ""), False


def _report_metrics(data):
    data = data or {}
    return {
        "daily_credit": data.get("daily_credit"),
        "streak_days": data.get("streak_days"),
        "cumulative_days": data.get("cumulative_days"),
        "total_credits": data.get("total_credits"),
    }


def _fmt_report(prefix, metrics, credit=None):
    parts = [prefix]
    if credit is not None:
        parts.append("本次 +%s 积分" % credit)
    parts.append("每日 %s 积分" % metrics.get("daily_credit"))
    parts.append("连续 %s 天" % metrics.get("streak_days"))
    parts.append("累计 %s 积分" % metrics.get("total_credits"))
    return "，".join(parts)


def _write_summary(result):
    path = os.environ.get("GITHUB_STEP_SUMMARY") or ""
    if not path:
        return
    icon = "✅ 成功" if result.get("ok") else "❌ 失败"
    lines = [
        "## 🌍 WorkBuddy 国际版每日签到战报",
        "",
        "- **最终状态**：%s（`%s`）" % (icon, result.get("result")),
        "- **一句话战报**：%s" % (result.get("report") or "（无）"),
        "",
        "```json",
        json.dumps({k: v for k, v in result.items() if k != "ok"}, ensure_ascii=False, indent=2),
        "```",
        "",
    ]
    try:
        with open(path, "a", encoding="utf-8") as f:
            f.write("\n".join(lines))
    except Exception:
        pass


def _fail(result, report, code=1):
    result.update({"ok": False, "result": result.get("result") or "ERROR",
                   "report": report, "needs_attention": True})
    print(json.dumps(result, ensure_ascii=False, indent=2))
    _write_summary(result)
    return code


def run_diagnose():
    rt, domain, uid_env = _env_cred()
    out = {"version": VERSION, "python": sys.version.split()[0], "domain": domain,
           "credential": {"present": bool(rt), "masked": _mask(rt),
                          "envelope": _looks_like_envelope(rt),
                          "source": "WB_INTL_REFRESH_TOKEN"}}
    if not rt or _looks_like_envelope(rt):
        out["ok"] = False
        out["note"] = "未配置明文国际版长效令牌（WB_INTL_REFRESH_TOKEN）"
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 1
    at, new_rt, err = refresh_access_token(rt, domain)
    out["refresh_ok"] = err is None and bool(at)
    out["refresh_error"] = err
    if at:
        uid = uid_env or _jwt_uid(at)
        out["uid_resolved"] = bool(uid)
        data, qerr = _query_status(at, uid, domain)
        out["status_api_ok"] = qerr is None
        out["status_error"] = qerr
        if data is not None:
            out["today_checked_in"] = data.get("today_checked_in")
            out["daily_credit"] = data.get("daily_credit")
            out["streak_days"] = data.get("streak_days")
            out["total_credits"] = data.get("total_credits")
    out["ok"] = bool(out.get("refresh_ok") and out.get("status_api_ok"))
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0 if out["ok"] else 1


def run_checkin(check_only=False):
    rt, domain, uid_env = _env_cred()
    result = {"ok": False, "result": "ERROR", "needs_attention": True}
    if not rt:
        return _fail(result, "未配置凭据 Secret WB_INTL_REFRESH_TOKEN")
    if _looks_like_envelope(rt):
        return _fail(result, "WB_INTL_REFRESH_TOKEN 填的是加密信封，云端无法解密；请重新同步明文长效令牌")
    at, _new_rt, err = refresh_access_token(rt, domain)
    if not at:
        return _fail(result, "长效令牌刷新失败：%s" % err)
    uid = uid_env or _jwt_uid(at)
    if not uid:
        return _fail(result, "无法解析账号 ID，请补充 Secret WB_INTL_UID")

    data, qerr = _query_status(at, uid, domain)
    if qerr:
        return _fail(result, qerr)
    metrics = _report_metrics(data)
    checked = bool(data.get("today_checked_in"))

    if check_only:
        result = {
            "ok": True,
            "result": "CHECK_ONLY_OK",
            "today_checked_in": checked,
            "daily_credit": metrics["daily_credit"],
            "streak_days": metrics["streak_days"],
            "total_credits": metrics["total_credits"],
            "report": "状态查询成功：今日%s，每日 %s 积分，连续签到 %s 天，累计 %s 积分" % (
                "已签到" if checked else "未签到", metrics["daily_credit"],
                metrics["streak_days"], metrics["total_credits"]),
            "needs_attention": False,
        }
        print(json.dumps(result, ensure_ascii=False, indent=2))
        _write_summary(result)
        return 0

    if checked:
        result = {
            "ok": True,
            "result": "ALREADY",
            "credits_gained": 0,
            "daily_credit": metrics["daily_credit"],
            "streak_days": metrics["streak_days"],
            "total_credits": metrics["total_credits"],
            "report": _fmt_report("今日已签过", metrics),
            "needs_attention": False,
        }
        print(json.dumps(result, ensure_ascii=False, indent=2))
        _write_summary(result)
        return 0

    claimed, credit, cerr, already = _claim(at, uid, domain)
    if cerr:
        return _fail(result, cerr)
    # 领取后回查一次，拿到最新连签与累计积分
    data2, qerr2 = _query_status(at, uid, domain)
    metrics2 = _report_metrics(data2) if data2 is not None else metrics
    if data2 is not None:
        checked2 = bool(data2.get("today_checked_in"))
    else:
        checked2 = claimed or already
    if claimed:
        result = {
            "ok": True,
            "result": "CLAIMED",
            "credits_gained": credit,
            "daily_credit": metrics2["daily_credit"],
            "streak_days": metrics2["streak_days"],
            "total_credits": metrics2["total_credits"],
            "report": _fmt_report("签到成功", metrics2, credit=credit),
            "needs_attention": False,
        }
    elif already and checked2:
        result = {
            "ok": True,
            "result": "ALREADY",
            "credits_gained": 0,
            "daily_credit": metrics2["daily_credit"],
            "streak_days": metrics2["streak_days"],
            "total_credits": metrics2["total_credits"],
            "report": _fmt_report("今日已签过", metrics2),
            "needs_attention": False,
        }
    else:
        return _fail(result, "领取未成功（接口未返回确认或回查仍未签到）")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    _write_summary(result)
    return 0


def main():
    ap = argparse.ArgumentParser(description="WorkBuddy 国际版每日自动签到（云端版）")
    ap.add_argument("--diagnose", action="store_true", help="只读自检")
    ap.add_argument("--check-only", action="store_true", help="只查状态，不领取")
    args = ap.parse_args()
    if args.diagnose:
        return run_diagnose()
    return run_checkin(check_only=args.check_only)


if __name__ == "__main__":
    raise SystemExit(main())
