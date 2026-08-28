#!/usr/bin/env python3
"""
Emre Tool PrivCheck - Local Privilege Escalation Audit Tool
Developed by Emre Tool

A read-only, local system auditor that finds the same
misconfigurations a red team enumeration script (like LinPEAS)
looks for - SUID/SGID binaries, weak file permissions, sudo
misconfigurations, writable PATH entries, cron job issues, and
world-writable sensitive files - and reports them so you can fix
them before an attacker finds them.

IMPORTANT - WHAT THIS TOOL DOES NOT DO:
- It never exploits anything.
- It never modifies, escalates, or attempts to gain privileges.
- It never touches any system other than the one it runs on.
- It performs only local, read-only filesystem and command
  inspection (equivalent to running standard *nix commands like
  `find`, `ls`, `sudo -l`).

LEGAL WARNING:
Only run this on systems you own or are explicitly authorized to
audit (e.g. your own machine, a lab VM, or a system in scope for
an authorized security assessment). Running it on systems you do
not control, even in read-only mode, requires the same
authorization any security audit would.
"""

import argparse
import grp
import json
import os
import platform
import pwd
import re
import stat
import subprocess
import sys
from datetime import datetime

BANNER = r"""
 _____                    _____           _   ____       _       _____ _               _
|  ___|                  |_   _|         | | |  _ \ _ __(_)_   _/ ____| |__   ___  ___| | __
| |__ _ __ ___  _ __ ___    | | ___   ___ | | | |_) | '__| \ \ / /|    | '_ \ / _ \/ __| |/ /
|  __| '_ ` _ \| '__/ _ \   | |/ _ \ / _ \| | |  __/| |  | |\ V / |    | | | |  __/ (__|   <
| |__| | | | | | | |  __/   | | (_) | (_) | | |_|   |_|  |_| \_/  |____|_| |_|\___|\___|_|\_\

   Emre Tool PrivCheck - Local Privilege Escalation Auditor
        (read-only, defensive enumeration only)
"""

SEVERITY_HIGH = "HIGH"
SEVERITY_MEDIUM = "MEDIUM"
SEVERITY_LOW = "LOW"
SEVERITY_INFO = "INFO"

# Binaries that, if SUID and unexpected, are classic privesc vectors.
# Reference list mirrors GTFOBins categories - used here only to flag,
# never to generate exploitation commands.
KNOWN_PRIVESC_SUID_BINARIES = {
    "nmap", "vim", "find", "bash", "sh", "python", "python3", "perl",
    "ruby", "lua", "less", "more", "awk", "man", "nano", "cp", "mv",
    "tar", "zip", "env", "ftp", "gdb", "systemctl", "docker",
}

SENSITIVE_FILES = [
    "/etc/passwd", "/etc/shadow", "/etc/sudoers", "/etc/crontab",
    "/root/.ssh/id_rsa", "/home", "/etc/ssh/sshd_config",
]


class Finding:
    def __init__(self, category, severity, title, detail):
        self.category = category
        self.severity = severity
        self.title = title
        self.detail = detail

    def to_dict(self):
        return {
            "category": self.category,
            "severity": self.severity,
            "title": self.title,
            "detail": self.detail,
        }


def run_cmd(cmd, timeout=10):
    """Run a read-only shell command and capture output. Never used for anything destructive."""
    try:
        result = subprocess.run(
            cmd, shell=False, capture_output=True, text=True, timeout=timeout
        )
        return result.stdout.strip()
    except Exception:
        return ""


def check_suid_sgid(findings):
    """Find SUID/SGID binaries - a classic first step in privesc enumeration."""
    if platform.system() == "Windows":
        return
    search_dirs = ["/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin"]
    for d in search_dirs:
        if not os.path.isdir(d):
            continue
        try:
            for entry in os.scandir(d):
                try:
                    st = entry.stat(follow_symlinks=False)
                except (OSError, PermissionError):
                    continue
                is_suid = bool(st.st_mode & stat.S_ISUID)
                is_sgid = bool(st.st_mode & stat.S_ISGID)
                if is_suid or is_sgid:
                    flags = []
                    if is_suid:
                        flags.append("SUID")
                    if is_sgid:
                        flags.append("SGID")
                    name = entry.name
                    severity = SEVERITY_HIGH if name in KNOWN_PRIVESC_SUID_BINARIES else SEVERITY_INFO
                    findings.append(Finding(
                        "SUID/SGID Binaries",
                        severity,
                        f"{'/'.join(flags)} bit set: {entry.path}",
                        "This binary runs with elevated privileges. If it appears on GTFOBins "
                        "as an escape vector, review whether it truly needs the SUID/SGID bit."
                        if severity == SEVERITY_HIGH else
                        "Standard elevated-privilege binary; verify it matches your OS package baseline.",
                    ))
        except PermissionError:
            continue


def check_world_writable(findings):
    """Find world-writable files in sensitive system directories."""
    if platform.system() == "Windows":
        return
    search_dirs = ["/etc", "/usr/local/bin", "/opt"]
    for d in search_dirs:
        if not os.path.isdir(d):
            continue
        for root, dirs, files in os.walk(d):
            # avoid descending too deep / into noisy trees
            if root.count(os.sep) - d.count(os.sep) > 2:
                dirs[:] = []
                continue
            for name in files:
                path = os.path.join(root, name)
                try:
                    st = os.lstat(path)
                except (OSError, PermissionError):
                    continue
                if stat.S_ISLNK(st.st_mode):
                    continue
                if st.st_mode & stat.S_IWOTH:
                    findings.append(Finding(
                        "World-Writable Files",
                        SEVERITY_HIGH,
                        f"World-writable file: {path}",
                        "Any local user can modify this file. If it is read by a privileged "
                        "process (cron, service, root script), this can lead to privilege escalation.",
                    ))


def check_sudo_permissions(findings):
    """Check the current user's sudo permissions for dangerous NOPASSWD/ALL entries."""
    if platform.system() == "Windows":
        return
    output = run_cmd(["sudo", "-n", "-l"])
    if not output:
        findings.append(Finding(
            "Sudo Configuration", SEVERITY_INFO,
            "Could not enumerate sudo permissions",
            "Either sudo is not installed, the user has no sudo rights, or a password is required "
            "(sudo -n was used to avoid prompting).",
        ))
        return

    if "NOPASSWD" in output:
        findings.append(Finding(
            "Sudo Configuration", SEVERITY_HIGH,
            "NOPASSWD sudo entries found",
            f"The current user can run at least one command via sudo without a password:\n{output}",
        ))
    if re.search(r"\(ALL\s*:\s*ALL\)\s*ALL", output) or "(ALL) ALL" in output:
        findings.append(Finding(
            "Sudo Configuration", SEVERITY_HIGH,
            "Full sudo access (ALL) detected",
            "The current user can run any command as any user via sudo.",
        ))


def check_path_env(findings):
    """Check for writable or relative directories in PATH - a classic PATH hijack vector."""
    path_var = os.environ.get("PATH", "")
    entries = path_var.split(os.pathsep)
    for entry in entries:
        if entry == "" or entry == ".":
            findings.append(Finding(
                "PATH Environment", SEVERITY_MEDIUM,
                "Current directory in PATH",
                "An empty or '.' entry in PATH means commands can be hijacked by placing "
                "malicious binaries in the current working directory.",
            ))
            continue
        if platform.system() != "Windows" and os.path.isdir(entry):
            try:
                st = os.stat(entry)
                if st.st_mode & stat.S_IWOTH:
                    findings.append(Finding(
                        "PATH Environment", SEVERITY_HIGH,
                        f"World-writable directory in PATH: {entry}",
                        "Any local user could place a malicious binary here that gets executed "
                        "instead of the intended command.",
                    ))
            except (OSError, PermissionError):
                continue


def check_cron_jobs(findings):
    """Inspect crontab and cron.d for scripts that are writable by non-owners."""
    if platform.system() == "Windows":
        return
    cron_paths = ["/etc/crontab", "/etc/cron.d"]
    for cp in cron_paths:
        if os.path.isfile(cp):
            _check_cron_file_permissions(cp, findings)
        elif os.path.isdir(cp):
            for f in os.listdir(cp):
                _check_cron_file_permissions(os.path.join(cp, f), findings)

    user_crontab = run_cmd(["crontab", "-l"])
    if user_crontab:
        findings.append(Finding(
            "Cron Jobs", SEVERITY_INFO,
            "User crontab present",
            "Review scheduled jobs for scripts running with unnecessary privileges or "
            "pointing to writable paths.",
        ))


def _check_cron_file_permissions(path, findings):
    try:
        st = os.stat(path)
    except (OSError, PermissionError):
        return
    if st.st_mode & stat.S_IWOTH:
        findings.append(Finding(
            "Cron Jobs", SEVERITY_HIGH,
            f"World-writable cron file: {path}",
            "This scheduled-task file can be modified by any local user, potentially leading "
            "to arbitrary code execution as the cron job's owner (often root).",
        ))


def check_sensitive_file_permissions(findings):
    """Check permissions on well-known sensitive files."""
    if platform.system() == "Windows":
        return
    for path in SENSITIVE_FILES:
        if not os.path.exists(path):
            continue
        try:
            st = os.stat(path)
        except (OSError, PermissionError):
            continue
        mode = stat.S_IMODE(st.st_mode)
        if path == "/etc/shadow" and (mode & stat.S_IROTH or mode & stat.S_IRGRP):
            findings.append(Finding(
                "Sensitive File Permissions", SEVERITY_HIGH,
                "/etc/shadow is readable by non-root users",
                f"Current permissions: {oct(mode)}. This file should only be readable by root.",
            ))
        if path == "/etc/sudoers" and (mode & stat.S_IWOTH or mode & stat.S_IWGRP):
            findings.append(Finding(
                "Sensitive File Permissions", SEVERITY_HIGH,
                "/etc/sudoers is writable by non-root users",
                f"Current permissions: {oct(mode)}. This would allow full privilege escalation.",
            ))
        if path.endswith("id_rsa") and (mode & stat.S_IROTH or mode & stat.S_IRGRP):
            findings.append(Finding(
                "Sensitive File Permissions", SEVERITY_MEDIUM,
                f"Private SSH key readable by others: {path}",
                f"Current permissions: {oct(mode)}. Private keys should be 600 (owner-only).",
            ))


def check_kernel_and_os_info(findings):
    """Informational: OS/kernel version, useful to cross-reference with known CVEs manually."""
    info = f"{platform.system()} {platform.release()} ({platform.version()})"
    findings.append(Finding(
        "System Information", SEVERITY_INFO,
        "OS / Kernel version",
        f"{info}. Cross-reference this version against public CVE databases (e.g. NVD) "
        "to check for known unpatched kernel vulnerabilities.",
    ))


def check_current_user_context(findings):
    """Informational: who are we running as, and what groups do we belong to."""
    if platform.system() == "Windows":
        findings.append(Finding(
            "User Context", SEVERITY_INFO,
            "Running on Windows",
            "Most checks in this tool target *nix systems. Windows-specific checks "
            "(service permissions, AlwaysInstallElevated, unquoted service paths) are "
            "not yet implemented - see Roadmap.",
        ))
        return
    try:
        user = pwd.getpwuid(os.getuid())
        groups = [grp.getgrgid(g).gr_name for g in os.getgroups()]
        findings.append(Finding(
            "User Context", SEVERITY_INFO,
            f"Running as: {user.pw_name} (uid={os.getuid()})",
            f"Group memberships: {', '.join(groups)}. Membership in groups like 'docker', "
            "'disk', or 'lxd' can itself be a privilege escalation path - review group "
            "membership against the principle of least privilege.",
        ))
    except Exception:
        pass


def run_all_checks():
    findings = []
    check_current_user_context(findings)
    check_kernel_and_os_info(findings)
    check_suid_sgid(findings)
    check_sudo_permissions(findings)
    check_path_env(findings)
    check_cron_jobs(findings)
    check_sensitive_file_permissions(findings)
    check_world_writable(findings)
    return findings


def print_report(findings):
    order = {SEVERITY_HIGH: 0, SEVERITY_MEDIUM: 1, SEVERITY_LOW: 2, SEVERITY_INFO: 3}
    findings_sorted = sorted(findings, key=lambda f: order.get(f.severity, 9))

    counts = {SEVERITY_HIGH: 0, SEVERITY_MEDIUM: 0, SEVERITY_LOW: 0, SEVERITY_INFO: 0}
    for f in findings_sorted:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    print(f"[*] Summary: {counts[SEVERITY_HIGH]} HIGH, {counts[SEVERITY_MEDIUM]} MEDIUM, "
          f"{counts[SEVERITY_LOW]} LOW, {counts[SEVERITY_INFO]} INFO\n")

    icons = {SEVERITY_HIGH: "🔴", SEVERITY_MEDIUM: "🟠", SEVERITY_LOW: "🟡", SEVERITY_INFO: "ℹ️ "}
    for f in findings_sorted:
        print(f"{icons.get(f.severity, '')} [{f.severity}] {f.category}: {f.title}")
        print(f"    {f.detail}\n")


def export_results(findings, fmt, filename):
    if fmt == "json":
        payload = {
            "scanned_at": datetime.now().isoformat(timespec="seconds"),
            "hostname": platform.node(),
            "findings": [f.to_dict() for f in findings],
        }
        with open(filename, "w") as f:
            json.dump(payload, f, indent=2)
    elif fmt == "csv":
        import csv
        with open(filename, "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["severity", "category", "title", "detail"])
            for finding in findings:
                writer.writerow([finding.severity, finding.category, finding.title, finding.detail])


def build_arg_parser():
    parser = argparse.ArgumentParser(
        prog="emre-tool-privcheck",
        description="Emre Tool PrivCheck - Local Privilege Escalation Audit Tool "
                     "(read-only, defensive - audits only the machine it runs on)",
    )
    parser.add_argument("-o", "--output", help="Output file path")
    parser.add_argument("--format", choices=["json", "csv"], default="json",
                         help="Export format when --output is used (default: json)")
    parser.add_argument("--no-banner-art", action="store_true", help="Suppress the ASCII banner on startup")
    return parser


def main():
    args = build_arg_parser().parse_args()

    if not args.no_banner_art:
        print(BANNER)

    print(f"[*] Emre Tool PrivCheck - local audit only")
    print(f"[*] Host: {platform.node()}")
    print(f"[*] Started: {datetime.now().isoformat(timespec='seconds')}\n")

    findings = run_all_checks()
    print_report(findings)

    if args.output:
        export_results(findings, args.format, args.output)
        print(f"[*] Results exported to {args.output} ({args.format})")

    print("[*] Emre Tool PrivCheck audit complete. Review HIGH severity findings first.")


if __name__ == "__main__":
    main()
