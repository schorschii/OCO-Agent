# Notebook Battery Health Check

Shows WARN if below 50%, CRIT if below 20% remaining battery health.

## Install on Linux
Move `battery_status.sh` into `/usr/lib/oco-agent/service-checks` and make it executable (simple `install -T -m 0755 -o root -g root ./battery_status.sh /usr/lib/oco-agent/service-checks/battery_status.sh` installation command via OCO package).

## Install on Windows
Move `battery_status.cmd` into `C:\Program Files\OCO Agent\service-checks`.
Move `battery_status.ps1` into `C:\Program Files`.
You can use simple `copy` commands in an OCO package.
