#!/bin/bash

# DPDP Device Audit Script for Linux
# Run with: sudo bash linux_dpdp_audit.sh
# Output: dpdp_audit_$(hostname)_$(date +%Y%m%d_%H%M%S).json

OUTPUT_FILE="dpdp_audit_$(hostname)_$(date +%Y%m%d_%H%M%S).json"

# Collect data
HOSTNAME=$(hostname)
OS_INFO="$(uname -s) $(uname -r)"
AUDIT_DATE="$(date -Iseconds)"

# Encryption
if command -v cryptsetup &> /dev/null && lsblk -o TYPE | grep -q "crypt"; then
    DISK_ENC="LUKS Enabled"
else
    DISK_ENC="Not Configured"
fi

if [ -f "$HOME/.Private" ] || grep -q "ecryptfs" /proc/mounts 2>/dev/null; then
    HOME_ENC="Enabled"
else
    HOME_ENC="Not Configured"
fi

# Access Control
PASS_MIN="Not Configured"
if [ -f "/etc/login.defs" ]; then
    VAL=$(grep "^PASS_MIN_LEN" /etc/login.defs | awk '{print $2}')
    if [ -n "$VAL" ]; then
        if [ "$VAL" -ge 8 ]; then
            PASS_MIN="Compliant (min $VAL chars)"
        else
            PASS_MIN="Non-Compliant (min $VAL chars)"
        fi
    fi
fi

SCREEN_LOCK="Not Configured or > 5 min"
if command -v gsettings &>/dev/null; then
    VAL=$(gsettings get org.gnome.desktop.session idle-delay 2>/dev/null | grep -oP '\d+')
    if [ -n "$VAL" ] && [ "$VAL" -gt 0 ] && [ "$VAL" -le 300 ]; then
        SCREEN_LOCK="Enabled (${VAL}s)"
    fi
fi

AUTO_LOGOUT="Not Configured"
[ -f "/etc/profile.d/autologout.sh" ] && AUTO_LOGOUT="Enabled"

SUDO_NO_PASS="No (Password Required)"
if sudo -n true 2>/dev/null; then SUDO_NO_PASS="Yes - Security Risk"; fi

ROOT_LOGIN="No or Not Checked"
if grep -q "^PermitRootLogin no" /etc/ssh/sshd_config 2>/dev/null; then ROOT_LOGIN="Yes"; fi

# Software Security
FW_STATUS="Disabled"
if command -v ufw &> /dev/null && ufw status | grep -q "active"; then
    FW_STATUS="Enabled (UFW)"
elif command -v iptables &> /dev/null && iptables -L -n | grep -q "Chain"; then
    FW_STATUS="Enabled (iptables)"
else
    FW_STATUS="Not Available"
fi

AV_STATUS="Not Installed"
if command -v clamscan &> /dev/null; then AV_STATUS="ClamAV"
elif ls /usr/lib/systemd/system/ 2>/dev/null | grep -q "clam"; then AV_STATUS="ClamAV Service"
fi

LAST_UPD="Unknown"
if command -v apt &> /dev/null; then 
    LAST_UPD=$(apt list --upgradable 2>/dev/null | head -1 | awk -F'/' '{print $2}' || echo "Up to date")
fi

OPEN_PORTS=$(ss -tuln 2>/dev/null | tail -n +2 | wc -l)
OPEN_PORTS=${OPEN_PORTS:-0}

APP_SOFT="No Approved List"
[ -f "/opt/approved_software.list" ] && APP_SOFT="Defined List Exists"

# Data Protection
DATA_ENC="No Encrypted Files Detected"
if find /home -name "*.gpg" 2>/dev/null | head -1 | grep -q .; then DATA_ENC="GPG Files Found"; fi

SENSITIVE_COUNT=$(find /home -maxdepth 3 -type f \( -name "*password*" -o -name "*credentials*" -o -name "*.key" \) 2>/dev/null | wc -l)

BACKUP="Not Configured"
if command -v rsync &> /dev/null && [ -f "$HOME/.backup_config" ]; then BACKUP="Configured"
elif [ -d "/backup" ]; then BACKUP="Backup Directory Exists"
fi

# Network Security
VPN="Not Configured"
if [ -f "/etc/openvpn/client.conf" ] || [ -d "/etc/vpn" ]; then VPN="Configured"; fi

DNS="Standard DNS"
RESOLV=$(grep "^nameserver" /etc/resolv.conf 2>/dev/null | head -1 | awk '{print $2}')
if echo "$RESOLV" | grep -qE "^(8.8.8.8|1.1.1.1|9.9.9.9)$"; then DNS="Secure (Cloudflare/Google/Quad9)"; fi

REMOTE="SSH Not Active"
if systemctl is-active --quiet ssh 2>/dev/null; then
    if grep -q "^PasswordAuthentication no" /etc/ssh/sshd_config 2>/dev/null; then REMOTE="SSH Key-Based Only"
    else REMOTE="SSH Enabled (Check Keys)"; fi
fi

# Browser Security
BROWSER="Unknown"
if command -v firefox &> /dev/null; then BROWSER="Firefox"
elif command -v google-chrome &> /dev/null; then BROWSER="Chrome"
elif command -v chromium &> /dev/null; then BROWSER="Chromium"
fi

COOKIE="Not Configured"
[ -d "$HOME/.mozilla/firefox" ] || [ -d "$HOME/.config/mozilla/firefox" ] && COOKIE="Firefox Configured"

EXT_AUDIT="No or Not Audited"
EXT_C=$(find "$HOME/.config" "$HOME/.mozilla" -name "extensions.json" 2>/dev/null | wc -l)
if [ "$EXT_C" -gt 0 ]; then EXT_AUDIT="Yes"; fi

# Incident Response
REMOTE_WIPE="Not Configured"
if command -v luksformat &> /dev/null || [ -f "/etc/crypttab" ]; then REMOTE_WIPE="LUKS Available"; fi

EMERGENCY="No"
[ -f "$HOME/.security_contacts" ] && EMERGENCY="Yes"

BREACH="No"
[ -f "$HOME/.dpdp_procedure" ] && BREACH="Yes"

# Safely remove any double quotes or backslashes to prevent JSON breaking
HOSTNAME="${HOSTNAME//\"/\\\"}"
OS_INFO="${OS_INFO//\"/\\\"}"
LAST_UPD="${LAST_UPD//\"/\\\"}"

cat <<EOF > "$OUTPUT_FILE"
{
  "audit_metadata": {
    "hostname": "${HOSTNAME}",
    "os": "${OS_INFO}",
    "audit_date": "${AUDIT_DATE}",
    "audit_type": "dpdp_device_compliance"
  },
  "encryption_status": {
    "disk_encryption": "${DISK_ENC}",
    "home_encryption": "${HOME_ENC}"
  },
  "access_controls": {
    "password_policy": "${PASS_MIN}",
    "screen_lock": "${SCREEN_LOCK}",
    "auto_logout": "${AUTO_LOGOUT}",
    "sudo_without_password": "${SUDO_NO_PASS}",
    "root_login_disabled": "${ROOT_LOGIN}"
  },
  "software_security": {
    "firewall_status": "${FW_STATUS}",
    "antivirus_installed": "${AV_STATUS}",
    "last_security_update": "${LAST_UPD}",
    "open_ports_count": ${OPEN_PORTS},
    "approved_software_only": "${APP_SOFT}"
  },
  "data_protection": {
    "data_at_rest_encrypted": "${DATA_ENC}",
    "sensitive_data_locations": ${SENSITIVE_COUNT},
    "backup_configured": "${BACKUP}"
  },
  "network_security": {
    "vpn_configured": "${VPN}",
    "dns_secure": "${DNS}",
    "remote_access_secure": "${REMOTE}"
  },
  "browser_security": {
    "default_browser": "${BROWSER}",
    "cookie_settings": "${COOKIE}",
    "browser_extensions_audited": "${EXT_AUDIT}"
  },
  "incident_response": {
    "remote_wipe_capability": "${REMOTE_WIPE}",
    "emergency_contacts_available": "${EMERGENCY}",
    "knows_breach_procedure": "${BREACH}"
  }
}
EOF

echo ""
echo "======================================"
echo "DPDP Device Audit Complete"
echo "======================================"
echo "Output file: $OUTPUT_FILE"
echo ""
echo "Upload this file to the DPDP Compliance System for analysis."
echo ""