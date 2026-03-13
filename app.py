"""
QR 签到 Demo — 带时间签名的二维码签到系统

功能：
  - 教师端：创建签到活动，生成带 HMAC 签名 + 过期时间的 QR 码（自动刷新）
  - 学生端：扫码 / 手动输入签到码完成签到
  - 面板：查看签到记录

安全机制：
  - HMAC-SHA256 签名防篡改
  - 可配置过期时间（默认 10 秒）
  - 每次刷新生成新签名，旧码自动失效
"""

import hashlib
import hmac
import io
import base64
import time
import secrets
from datetime import datetime

from flask import (
    Flask, render_template, request, redirect,
    url_for, flash, jsonify,
)
import qrcode

# ──────────────────────── 配置 ────────────────────────

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)

# HMAC 密钥（生产环境应从环境变量读取）
HMAC_SECRET = secrets.token_hex(16)

# QR 码默认有效秒数
DEFAULT_EXPIRE_SECONDS = 10

# ──────────────────────── 内存存储 ────────────────────────

# 签到活动 {activity_id: {name, created_at, expire_seconds}}
activities: dict[str, dict] = {}

# 签到记录 [{activity_id, student_name, signed_at}]
sign_records: list[dict] = []

# ──────────────────────── 签名工具 ────────────────────────


def generate_signature(activity_id: str, timestamp: int) -> str:
    """
    用 HMAC-SHA256 对 activity_id + timestamp 签名。
    签名 = HMAC(secret, "activity_id|timestamp") 的前 16 位 hex。
    """
    msg = f"{activity_id}|{timestamp}".encode()
    sig = hmac.new(HMAC_SECRET.encode(), msg, hashlib.sha256).hexdigest()
    return sig[:16]


def verify_signature(activity_id: str, timestamp: int, signature: str) -> bool:
    """验证签名并检查是否过期。"""
    activity = activities.get(activity_id)
    if not activity:
        return False

    expire_seconds = activity.get("expire_seconds", DEFAULT_EXPIRE_SECONDS)
    now = int(time.time())

    # 检查过期
    if now - timestamp > expire_seconds:
        return False

    # 检查签名
    expected = generate_signature(activity_id, timestamp)
    return hmac.compare_digest(expected, signature)


def make_qr_base64(data: str) -> str:
    """生成 QR 码并返回 base64 编码的 PNG 图片。"""
    qr = qrcode.QRCode(version=1, box_size=8, border=2)
    qr.add_data(data)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    buf = io.BytesIO()
    img.save(buf, "PNG")
    return base64.b64encode(buf.getvalue()).decode()


# ──────────────────────── 路由 ────────────────────────


@app.route("/")
def index():
    """首页 — 选择角色。"""
    return render_template("index.html")


# ── 教师端 ──


@app.route("/teacher", methods=["GET", "POST"])
def teacher():
    """教师端 — 创建签到活动。"""
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        expire = request.form.get("expire", str(DEFAULT_EXPIRE_SECONDS))
        if not name:
            flash("请输入活动名称", "error")
            return redirect(url_for("teacher"))

        activity_id = secrets.token_hex(4)
        activities[activity_id] = {
            "name": name,
            "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "expire_seconds": max(5, int(expire)),
        }
        return redirect(url_for("teacher_qr", activity_id=activity_id))

    return render_template("teacher.html", activities=activities)


@app.route("/teacher/qr/<activity_id>")
def teacher_qr(activity_id: str):
    """教师端 — 展示自动刷新的 QR 码。"""
    activity = activities.get(activity_id)
    if not activity:
        flash("活动不存在", "error")
        return redirect(url_for("teacher"))

    return render_template(
        "teacher_qr.html",
        activity_id=activity_id,
        activity=activity,
    )


@app.route("/api/qr/<activity_id>")
def api_qr(activity_id: str):
    """API — 生成当前时刻的签名 QR 码数据。"""
    activity = activities.get(activity_id)
    if not activity:
        return jsonify({"error": "活动不存在"}), 404

    ts = int(time.time())
    sig = generate_signature(activity_id, ts)
    expire = activity["expire_seconds"]

    # QR 码中编码的签到 URL
    sign_url = url_for(
        "student_sign",
        activity_id=activity_id,
        ts=ts,
        sig=sig,
        _external=True,
    )

    qr_b64 = make_qr_base64(sign_url)

    return jsonify({
        "qr_image": qr_b64,
        "sign_url": sign_url,
        "timestamp": ts,
        "expire_seconds": expire,
        "signature": sig,
    })


# ── 学生端 ──


@app.route("/student")
def student():
    """学生端 — 选择签到方式。"""
    return render_template("student.html", activities=activities)


@app.route("/sign/<activity_id>")
def student_sign(activity_id: str):
    """学生端 — 验证签名并完成签到。"""
    ts = request.args.get("ts", type=int)
    sig = request.args.get("sig", "")

    if not ts or not sig:
        flash("无效的签到链接（缺少参数）", "error")
        return redirect(url_for("student"))

    if not verify_signature(activity_id, ts, sig):
        # 判断是过期还是签名无效
        activity = activities.get(activity_id)
        if not activity:
            flash("活动不存在", "error")
        elif int(time.time()) - ts > activity["expire_seconds"]:
            flash(f"二维码已过期（有效期 {activity['expire_seconds']} 秒）", "error")
        else:
            flash("签名验证失败，二维码无效", "error")
        return render_template("sign_result.html", success=False, activity_id=activity_id)

    # 签到成功 — 进入填写姓名页面
    return render_template(
        "sign_form.html",
        activity_id=activity_id,
        activity=activities[activity_id],
        ts=ts,
        sig=sig,
    )


@app.route("/sign/<activity_id>/confirm", methods=["POST"])
def sign_confirm(activity_id: str):
    """学生端 — 确认签到（提交姓名）。"""
    ts = request.form.get("ts", type=int)
    sig = request.form.get("sig", "")
    student_name = request.form.get("student_name", "").strip()

    if not student_name:
        flash("请输入姓名", "error")
        return redirect(url_for("student"))

    # 再次验证（防止表单停留过久）
    if not verify_signature(activity_id, ts, sig):
        flash("签到码已过期，请重新扫码", "error")
        return render_template("sign_result.html", success=False, activity_id=activity_id)

    # 检查是否已签到
    already = any(
        r["activity_id"] == activity_id and r["student_name"] == student_name
        for r in sign_records
    )
    if already:
        flash(f"「{student_name}」已经签到过了", "warning")
        return render_template("sign_result.html", success=True, activity_id=activity_id)

    sign_records.append({
        "activity_id": activity_id,
        "student_name": student_name,
        "signed_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    })

    flash(f"签到成功！欢迎 {student_name}", "success")
    return render_template("sign_result.html", success=True, activity_id=activity_id)


# ── 面板 ──


@app.route("/dashboard")
def dashboard():
    """签到记录面板。"""
    return render_template(
        "dashboard.html",
        activities=activities,
        records=sign_records,
    )


# ──────────────────────── 启动 ────────────────────────

if __name__ == "__main__":
    print("=" * 50)
    print("  QR 签到 Demo 已启动")
    print("  访问 http://127.0.0.1:5000")
    print("=" * 50)
    app.run(debug=True, host="0.0.0.0", port=5000)
