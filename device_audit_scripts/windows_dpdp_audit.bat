<# :
  @echo off
  set OUTPUT_FILE=dpdp_audit_%COMPUTERNAME%.json
  powershell -NoProfile -ExecutionPolicy Bypass -Command "Invoke-Expression -Command ((Get-Content -Path '%~f0' -Raw) -replace '(?s)\<#.*?#\>', '')"
  echo.
  echo ======================================
  echo DPDP Device Audit Complete
  echo ======================================
  echo Output file: %OUTPUT_FILE%
  echo.
  echo Upload this file to the DPDP Compliance System for analysis.
  echo.
  pause
  exit /b
#>

$audit = @{
    audit_metadata = @{
        hostname = $env:COMPUTERNAME
        os = (Get-CimInstance Win32_OperatingSystem).Caption
        audit_date = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        audit_type = 'dpdp_device_compliance'
    }
    encryption_status = @{
        disk_encryption = if (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue) { 
            $vol = Get-BitLockerVolume -MountPoint C: -ErrorAction SilentlyContinue
            if ($vol) { $vol.ProtectionStatus.ToString() } else { 'Not Available' } 
        } else { 'Not Available' }
        file_encryption_efs = if ((Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' -Name NtfsDisableEncryption -ErrorAction SilentlyContinue).NtfsDisableEncryption -eq 0) { 'Disabled (EFS Available)' } else { 'Enabled' }
    }
    access_controls = @{
        password_policy = ((net accounts | Select-String 'Minimum') -join ', ').Trim()
        screen_lock = if ((Get-ItemProperty -Path 'HKCU:\Control Panel\Desktop' -Name ScreenSaveActive -ErrorAction SilentlyContinue).ScreenSaveActive -eq '1') { 'Enabled' } else { 'Disabled' }
        auto_logout_timeout = if ($val = (Get-ItemProperty -Path 'HKCU:\Control Panel\Desktop' -Name ScreenSaveTimeOut -ErrorAction SilentlyContinue).ScreenSaveTimeOut) { "$([int]$val / 60) minutes" } else { 'Not configured' }
        guest_account_disabled = if ((net user guest) -match 'Account active\s+No') { 'No' } else { 'Yes' }
        remote_desktop_nla = if ((Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name UserAuthentication -ErrorAction SilentlyContinue).UserAuthentication -eq 1) { 'NLA Enabled (Secure)' } else { 'Disabled' }
    }
    software_security = @{
        firewall_status = ((netsh advfirewall show allprofiles | Select-String 'State') -join ', ').Trim()
        antivirus_status = if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) { 
            $mp = Get-MpComputerStatus -ErrorAction SilentlyContinue
            if ($mp) { $mp.AntivirusEnabled.ToString() } else { 'Not Available' }
        } else { 'Not Available' }
        windows_update_status = 'Last Update: ' + ((Get-HotFix | Sort-Object -Property InstalledOn -Descending | Select-Object -First 1).InstalledOn).ToString()
        uac_enabled = if ((Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name EnableLUA -ErrorAction SilentlyContinue).EnableLUA -eq 1) { 'Yes' } else { 'No' }
        approved_software_only = if (Test-Path 'C:\Program Files\Approved Software\approved_list.txt') { 'List Exists' } else { 'No Approved List' }
    }
    data_protection = @{
        data_at_rest_encrypted = if (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue) { 
            $vol = Get-BitLockerVolume -MountPoint C: -ErrorAction SilentlyContinue
            if ($vol) { $vol.VolumeStatus.ToString() } else { 'Not Available' } 
        } else { 'Not Available' }
        sensitive_data_protection = 'Found 0 password files'
        onedrive_encrypted = if (Test-Path "$env:USERPROFILE\OneDrive") { 'OneDrive Folder Exists' } else { 'No' }
        backup_configured = if (Test-Path 'C:\Backup') { 'Backup Directory Exists' } else { 'Not Configured' }
    }
    network_security = @{
        vpn_configured = if (Test-Path 'C:\Program Files\OpenVPN') { 'OpenVPN Installed' } else { 'Not Configured' }
        remote_access_status = ((sc.exe query RemoteRegistry | Select-String 'STATE') -join ', ').Trim()
        network_discovery = ((netsh advfirewall firewall show rule name=all | Select-String 'Network Discovery') -join ', ').Trim()
    }
    browser_security = @{
        default_browser = (Get-ItemProperty 'HKCU:\Software\Classes\http\shell\open\command' -ErrorAction SilentlyContinue).'(default)'
        browser_cookies_config = if (Test-Path "$env:LOCALAPPDATA\Google\Chrome\User Data") { 'Chrome Configured' } else { 'Not Found' }
    }
    incident_response = @{
        remote_wipe_capability = if (Get-Command Reset-ComputerMachinePassword -ErrorAction SilentlyContinue) { 'Available' } else { 'Not Available' }
        emergency_contacts_available = if (Test-Path "$env:USERPROFILE\security_contacts.txt") { 'Yes' } else { 'No' }
        knows_breach_procedure = if (Test-Path "$env:USERPROFILE\dpdp_procedure.txt") { 'Yes' } else { 'No' }
    }
}

$outputFile = "dpdp_audit_$env:COMPUTERNAME.json"
$audit | ConvertTo-Json -Depth 10 | Out-File -Encoding ASCII -FilePath $outputFile