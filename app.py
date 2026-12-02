import json
import os
import re
from datetime import datetime

from flask import (
    Flask, render_template, redirect, url_for,
    request, flash, send_from_directory, abort, jsonify
)
from flask_sqlalchemy import SQLAlchemy
from flask_login import (
    LoginManager, UserMixin, login_user,
    login_required, logout_user, current_user
)
from werkzeug.security import generate_password_hash, check_password_hash
from sqlalchemy import text

from scanner_runner import execute_audit_rules
from scoring import calculate_compliance_score
from reporter import export_html_report

try:
    import psutil
except ImportError:
    psutil = None

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-change-this-secret-key-in-prod")
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///ahhcs.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
REPORTS_DIR = os.path.join(BASE_DIR, "reports")
os.makedirs(REPORTS_DIR, exist_ok=True)

db = SQLAlchemy(app)
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = "login"


class User(UserMixin, db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(150), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    created_at = db.Column(db.String(50), default=lambda: datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    reports = db.relationship("ScanReport", backref="author", lazy=True)


class ScanReport(db.Model):
    __tablename__ = "scan_reports"
    id = db.Column(db.Integer, primary_key=True)
    user_scan_number = db.Column(db.Integer, nullable=False, default=1)
    timestamp = db.Column(db.String(50), nullable=False)
    score_percentage = db.Column(db.Float, nullable=False)
    passed_checks = db.Column(db.Integer, nullable=False)
    total_checks = db.Column(db.Integer, nullable=False)
    execution_time = db.Column(db.Float, default=0.0)
    report_file = db.Column(db.String(255), nullable=True)
    results_json = db.Column(db.Text, nullable=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


def ensure_schema():
    db.create_all()
    with db.engine.begin() as conn:
        user_cols = [row[1] for row in conn.execute(text("PRAGMA table_info(users)"))]
        if "created_at" not in user_cols:
            conn.execute(text("ALTER TABLE users ADD COLUMN created_at VARCHAR(50)"))

        report_cols = [row[1] for row in conn.execute(text("PRAGMA table_info(scan_reports)"))]
        if "user_scan_number" not in report_cols:
            conn.execute(text("ALTER TABLE scan_reports ADD COLUMN user_scan_number INTEGER DEFAULT 1"))
        if "execution_time" not in report_cols:
            conn.execute(text("ALTER TABLE scan_reports ADD COLUMN execution_time FLOAT DEFAULT 0.0"))
        if "report_file" not in report_cols:
            conn.execute(text("ALTER TABLE scan_reports ADD COLUMN report_file VARCHAR(255)"))
        if "results_json" not in report_cols:
            conn.execute(text("ALTER TABLE scan_reports ADD COLUMN results_json TEXT"))

    for user in User.query.all():
        user_reports = ScanReport.query.filter_by(user_id=user.id).order_by(ScanReport.id.asc()).all()
        for idx, rep in enumerate(user_reports, start=1):
            if rep.user_scan_number != idx:
                rep.user_scan_number = idx
    db.session.commit()


with app.app_context():
    ensure_schema()


def validate_strong_password(password: str) -> tuple[bool, str]:
    if not password or len(password) < 8:
        return False, "Password must be at least 8 characters long."
    if not re.search(r"[A-Z]", password):
        return False, "Password must include at least one uppercase letter."
    if not re.search(r"\d", password):
        return False, "Password must include at least one number."
    if not re.search(r"[^A-Za-z0-9]", password):
        return False, "Password must include at least one special character."
    return True, ""


def _read_sysfs_int(path: str):
    if not os.path.exists(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as f:
            return int(f.read().strip())
    except (OSError, ValueError):
        return None


def _read_sysfs_str(path: str):
    if not os.path.exists(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return None


def get_battery_health() -> str:
    for bat_dir in ("/sys/class/power_supply/BAT0", "/sys/class/power_supply/BAT1"):
        if not os.path.isdir(bat_dir):
            continue

        energy_full = _read_sysfs_int(os.path.join(bat_dir, "energy_full"))
        energy_design = _read_sysfs_int(os.path.join(bat_dir, "energy_full_design"))
        charge_full = _read_sysfs_int(os.path.join(bat_dir, "charge_full"))
        charge_design = _read_sysfs_int(os.path.join(bat_dir, "charge_full_design"))

        health_pct = None
        if energy_full and energy_design and energy_design > 0:
            health_pct = round((energy_full / energy_design) * 100)
        elif charge_full and charge_design and charge_design > 0:
            health_pct = round((charge_full / charge_design) * 100)

        charge_pct = _read_sysfs_int(os.path.join(bat_dir, "capacity"))
        status_str = _read_sysfs_str(os.path.join(bat_dir, "status"))

        if charge_pct is None and psutil and hasattr(psutil, "sensors_battery"):
            bat = psutil.sensors_battery()
            if bat is not None:
                charge_pct = round(float(bat.percent), 1)
                if not status_str:
                    status_str = "Charging" if bat.power_plugged else "Discharging"

        if health_pct is not None or charge_pct is not None:
            parts = []
            if health_pct is not None:
                parts.append(f"Health: {health_pct}%")
            if charge_pct is not None:
                c_txt = f"Charge: {charge_pct}%"
                if status_str:
                    c_txt += f" ({status_str})"
                parts.append(c_txt)
            return " | ".join(parts)

    if psutil and hasattr(psutil, "sensors_battery"):
        bat = psutil.sensors_battery()
        if bat is not None:
            state = "Charging" if bat.power_plugged else "Discharging"
            return f"Charge: {round(float(bat.percent), 1)}% ({state})"

    return "No Battery Detected"


def get_ssd_status() -> str:
    pseudo_fs = {"tmpfs", "devtmpfs", "squashfs", "overlay", "proc", "sysfs", "cgroup2"}
    try:
        if psutil:
            seen_devices = set()
            total_bytes = used_bytes = free_bytes = 0

            for part in psutil.disk_partitions(all=False):
                if part.fstype in pseudo_fs or part.device in seen_devices:
                    continue
                try:
                    usage = psutil.disk_usage(part.mountpoint)
                except OSError:
                    continue
                if usage.total < 2 * (1024 ** 3):
                    continue
                seen_devices.add(part.device)
                total_bytes += usage.total
                used_bytes += usage.used
                free_bytes += usage.free

            if total_bytes <= 0:
                usage = psutil.disk_usage("/")
                total_bytes, used_bytes, free_bytes = usage.total, usage.used, usage.free
        else:
            st = os.statvfs("/")
            total_bytes = st.f_blocks * st.f_frsize
            free_bytes = st.f_bavail * st.f_frsize
            used_bytes = max(0, total_bytes - free_bytes)

        if total_bytes <= 0:
            return "Unavailable"

        total_gb = total_bytes / (1024 ** 3)
        used_gb = used_bytes / (1024 ** 3)
        free_gb = free_bytes / (1024 ** 3)
        used_pct = round((used_bytes / total_bytes) * 100, 1)
        return f"Used: {used_gb:.1f} GB | Left: {free_gb:.1f} GB / {total_gb:.1f} GB ({used_pct}% used)"
    except OSError:
        return "Check Error"


def get_ram_status() -> str:
    try:
        if psutil:
            vm = psutil.virtual_memory()
            total_bytes = vm.total
            avail_bytes = vm.available
            used_bytes = max(0, total_bytes - avail_bytes)
        else:
            mem = {}
            with open("/proc/meminfo", "r", encoding="utf-8") as f:
                for line in f:
                    if ":" in line:
                        k, v = line.split(":", 1)
                        mem[k.strip()] = int(v.strip().split()[0]) * 1024
            total_bytes = mem.get("MemTotal", 0)
            avail_bytes = mem.get("MemAvailable", 0)
            used_bytes = max(0, total_bytes - avail_bytes)

        if total_bytes <= 0:
            return "Unavailable"

        total_gb = total_bytes / (1024 ** 3)
        used_gb = used_bytes / (1024 ** 3)
        avail_gb = avail_bytes / (1024 ** 3)
        used_pct = round((used_bytes / total_bytes) * 100, 1)
        return f"Used: {used_gb:.1f} GB | Left: {avail_gb:.1f} GB / {total_gb:.1f} GB ({used_pct}% used)"
    except OSError:
        return "Check Error"


def get_system_health() -> dict:
    return {
        "battery": get_battery_health(),
        "ssd": get_ssd_status(),
        "ram": get_ram_status(),
    }


def inject_report_controls(html_path: str, dashboard_url: str, download_url: str = ""):
    if not os.path.exists(html_path):
        return

    with open(html_path, "r", encoding="utf-8") as f:
        content = f.read()

    content = re.sub(
        r"<!-- AHHCS_CONTROLS_START -->.*?<!-- AHHCS_CONTROLS_END -->",
        "",
        content,
        flags=re.DOTALL
    )

    download_btn_html = (
        f'<a href="{download_url}" download class="ahhcs-action-btn">Download HTML</a>'
        if download_url else ""
    )

    controls_html = f"""<!-- AHHCS_CONTROLS_START -->
    <style>
        #ahhcs-top-bar {{
            max-width: 1060px;
            margin: 18px auto 12px auto;
            padding: 10px 16px;
            background: #ffffff;
            border: 1px solid #000000;
            font-family: monospace;
            display: flex;
            align-items: center;
            justify-content: space-between;
            flex-wrap: wrap;
            gap: 10px;
            box-sizing: border-box;
        }}
        .ahhcs-actions {{
            display: flex;
            align-items: center;
            gap: 8px;
            flex-wrap: wrap;
        }}
        .ahhcs-back-btn {{
            text-decoration: none;
            background: #000000;
            color: #ffffff;
            padding: 8px 14px;
            font-weight: bold;
            border: 1px solid #000000;
            display: inline-flex;
            align-items: center;
            gap: 6px;
        }}
        .ahhcs-action-btn {{
            text-decoration: none;
            background: #ffffff;
            color: #000000;
            padding: 8px 14px;
            font-weight: bold;
            border: 1px solid #000000;
            cursor: pointer;
            font-family: monospace;
            font-size: 13px;
        }}
        .ahhcs-action-btn:hover {{
            background: #f1f5f9;
        }}
        #ahhcs-severity-bar {{
            max-width: 1060px;
            width: 100%;
            box-sizing: border-box;
            margin: 12px auto 18px auto;
            padding: 10px 14px;
            background: #ffffff;
            border: 1px solid #000000;
            font-family: monospace;
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            gap: 8px;
        }}
        .ahhcs-sev-btn {{
            cursor: pointer;
            padding: 6px 12px;
            background: #ffffff;
            font-family: monospace;
            font-weight: bold;
            border: 1px solid #000000;
            color: #000000;
        }}
        .ahhcs-sev-btn.active {{
            background: #000000 !important;
            color: #ffffff !important;
        }}
        .ahhcs-hidden {{
            display: none !important;
        }}
        @media print {{
            #ahhcs-top-bar, #ahhcs-severity-bar {{
                display: none !important;
            }}
        }}
    </style>
    <div id="ahhcs-top-bar">
        <a href="{dashboard_url}" class="ahhcs-back-btn">&larr; Back to Dashboard</a>
        <div class="ahhcs-actions">
            <button type="button" class="ahhcs-action-btn" onclick="window.print()">Print / Save PDF</button>
            {download_btn_html}
        </div>
    </div>
    <div id="ahhcs-severity-bar">
        <span style="font-weight:bold;">Severity:</span>
        <button type="button" class="ahhcs-sev-btn active" data-sev="ALL" onclick="ahhcsFilterSeverity('ALL')">[ALL]</button>
        <button type="button" class="ahhcs-sev-btn" data-sev="HIGH" onclick="ahhcsFilterSeverity('HIGH')">[HIGH]</button>
        <button type="button" class="ahhcs-sev-btn" data-sev="MEDIUM" onclick="ahhcsFilterSeverity('MEDIUM')">[MID]</button>
        <button type="button" class="ahhcs-sev-btn" data-sev="LOW" onclick="ahhcsFilterSeverity('LOW')">[LOW]</button>
        <button type="button" class="ahhcs-sev-btn" data-sev="NONE" onclick="ahhcsFilterSeverity('NONE')">[NONE]</button>
    </div>
    <script>
    function ahhcsFilterSeverity(level) {{
        const target = level.toUpperCase();
        document.querySelectorAll(".ahhcs-sev-btn").forEach(btn => {{
            btn.classList.toggle("active", btn.getAttribute("data-sev") === target);
        }});
        document.querySelectorAll(".severity-section").forEach(sec => {{
            const secSev = (sec.getAttribute("data-section-sev") || "").toUpperCase();
            sec.classList.toggle("ahhcs-hidden", target !== "ALL" && secSev !== target);
        }});
    }}
    </script>
    <!-- AHHCS_CONTROLS_END -->"""

    if "<body" in content:
        idx = content.find(">", content.find("<body"))
        if idx != -1:
            content = content[:idx + 1] + controls_html + content[idx + 1:]
    else:
        content = controls_html + content

    with open(html_path, "w", encoding="utf-8") as f:
        f.write(content)


def _parse_report_results(report: ScanReport) -> list:
    if not report.results_json:
        return []
    try:
        data = json.loads(report.results_json)
        return data if isinstance(data, list) else []
    except (ValueError, TypeError):
        return []


def build_report_comparison(previous_report: ScanReport, current_report: ScanReport) -> dict:
    """Compares previous_report (baseline) against current_report (present)."""
    score_delta = round(current_report.score_percentage - previous_report.score_percentage, 2)
    passed_delta = current_report.passed_checks - previous_report.passed_checks
    exec_delta = round((current_report.execution_time or 0.0) - (previous_report.execution_time or 0.0), 4)

    prev_items = _parse_report_results(previous_report)
    curr_items = _parse_report_results(current_report)

    prev_map = {item.get("rule_id"): item for item in prev_items if item.get("rule_id")}
    curr_map = {item.get("rule_id"): item for item in curr_items if item.get("rule_id")}
    all_ids = list(dict.fromkeys(list(prev_map.keys()) + list(curr_map.keys())))

    newly_fixed = []
    regressed = []
    still_failing = []

    for rid in all_ids:
        prev_r = prev_map.get(rid)
        curr_r = curr_map.get(rid)
        prev_passed = bool(prev_r.get("passed")) if prev_r else None
        curr_passed = bool(curr_r.get("passed")) if curr_r else None
        base_entry = dict(curr_r or prev_r or {})
        base_entry["prev_actual"] = prev_r.get("actual") if prev_r else "N/A"
        base_entry["curr_actual"] = curr_r.get("actual") if curr_r else "N/A"

        if prev_passed is False and curr_passed is True:
            newly_fixed.append(base_entry)
        elif prev_passed is True and curr_passed is False:
            regressed.append(base_entry)
        elif curr_passed is False:
            still_failing.append(base_entry)

    return {
        "score_delta": score_delta,
        "passed_delta": passed_delta,
        "exec_delta": exec_delta,
        "newly_fixed": newly_fixed,
        "regressed": regressed,
        "still_failing": still_failing,
        "has_rule_details": bool(prev_items and curr_items),
    }


@app.route("/")
def index():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""

        if not username or not password:
            flash("Username and password are required.", "danger")
            return redirect(url_for("register"))

        valid_pw, pw_msg = validate_strong_password(password)
        if not valid_pw:
            flash(pw_msg, "danger")
            return redirect(url_for("register"))

        if User.query.filter_by(username=username).first():
            flash("Username already exists.", "danger")
            return redirect(url_for("register"))

        new_user = User(
            username=username,
            password_hash=generate_password_hash(password, method="pbkdf2:sha256")
        )
        db.session.add(new_user)
        db.session.commit()

        flash("Registration successful. Please log in.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""

        valid_pw, pw_msg = validate_strong_password(password)
        if not valid_pw:
            flash(f"Login blocked: {pw_msg}", "danger")
            return redirect(url_for("login"))

        user = User.query.filter_by(username=username).first()
        if user and check_password_hash(user.password_hash, password):
            login_user(user)
            return redirect(url_for("dashboard"))

        flash("Invalid username or password.", "danger")

    return render_template("login.html")


@app.route("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    user_reports = (
        ScanReport.query
        .filter_by(user_id=current_user.id)
        .order_by(ScanReport.user_scan_number.desc(), ScanReport.id.desc())
        .all()
    )
    latest_report = user_reports[0] if len(user_reports) >= 1 else None
    previous_report = user_reports[1] if len(user_reports) >= 2 else None

    return render_template(
        "dashboard.html",
        username=current_user.username,
        reports=user_reports,
        latest_report=latest_report,
        previous_report=previous_report,
        health=get_system_health()
    )


@app.route("/api/system-health")
@login_required
def api_system_health():
    return jsonify(get_system_health())


@app.route("/run-scan", methods=["POST"])
@login_required
def run_scan():
    rules_path = os.path.join(BASE_DIR, "rules.json")
    audit_results, duration = execute_audit_rules(rules_path, "all")
    score_data = calculate_compliance_score(audit_results)
    score_data["execution_time_seconds"] = duration

    next_scan_num = ScanReport.query.filter_by(user_id=current_user.id).count() + 1

    new_report = ScanReport(
        user_scan_number=next_scan_num,
        timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        score_percentage=score_data["score_percentage"],
        passed_checks=score_data["passed_checks"],
        total_checks=score_data["total_checks"],
        execution_time=duration,
        report_file="",
        results_json=json.dumps(audit_results),
        user_id=current_user.id
    )
    db.session.add(new_report)
    db.session.flush()

    filename = f"report_user_{current_user.id}_scan_{new_report.id}.html"
    full_path = os.path.join(REPORTS_DIR, filename)

    export_html_report(audit_results, score_data, full_path)
    inject_report_controls(
        full_path,
        url_for("dashboard"),
        url_for("download_report", report_id=new_report.id)
    )

    new_report.report_file = filename
    db.session.commit()

    return redirect(url_for("view_report", report_id=new_report.id))


@app.route("/compare")
@login_required
def compare_select():
    prev_id = request.args.get("previous_id", type=int)
    curr_id = request.args.get("current_id", type=int)
    if not prev_id or not curr_id:
        flash("Please select both a previous report and a present report to compare.", "warning")
        return redirect(url_for("dashboard"))
    return redirect(url_for("compare_reports", report_a_id=prev_id, report_b_id=curr_id))


@app.route("/compare/<int:report_a_id>/<int:report_b_id>")
@login_required
def compare_reports(report_a_id: int, report_b_id: int):
    rep_a = db.session.get(ScanReport, report_a_id)
    rep_b = db.session.get(ScanReport, report_b_id)
    if not rep_a or not rep_b or rep_a.user_id != current_user.id or rep_b.user_id != current_user.id:
        abort(404)

    if rep_a.user_scan_number <= rep_b.user_scan_number:
        previous_report, current_report = rep_a, rep_b
    else:
        previous_report, current_report = rep_b, rep_a

    comparison = build_report_comparison(previous_report, current_report)
    return render_template(
        "compare.html",
        username=current_user.username,
        previous_report=previous_report,
        current_report=current_report,
        comparison=comparison
    )


@app.route("/report/<int:report_id>")
@login_required
def view_report(report_id: int):
    report = db.session.get(ScanReport, report_id)
    if not report or report.user_id != current_user.id or not report.report_file:
        abort(404)

    safe_name = os.path.basename(report.report_file)
    full_path = os.path.join(REPORTS_DIR, safe_name)
    if not os.path.exists(full_path):
        flash("Report file not found on disk.", "danger")
        return redirect(url_for("dashboard"))

    inject_report_controls(
        full_path,
        url_for("dashboard"),
        url_for("download_report", report_id=report.id)
    )
    return send_from_directory(REPORTS_DIR, safe_name)


@app.route("/report/<int:report_id>/download")
@login_required
def download_report(report_id: int):
    report = db.session.get(ScanReport, report_id)
    if not report or report.user_id != current_user.id or not report.report_file:
        abort(404)

    safe_name = os.path.basename(report.report_file)
    full_path = os.path.join(REPORTS_DIR, safe_name)
    if not os.path.exists(full_path):
        flash("Report file not found on disk.", "danger")
        return redirect(url_for("dashboard"))

    inject_report_controls(
        full_path,
        url_for("dashboard"),
        url_for("download_report", report_id=report.id)
    )
    return send_from_directory(
        REPORTS_DIR,
        safe_name,
        as_attachment=True,
        download_name=f"ahhcs_scan_{report.user_scan_number}.html"
    )


if __name__ == "__main__":
    app.run(debug=True, port=5000)