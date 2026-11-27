# Notebook Battery Health Check

Shows WARN if below 50%, CRIT if below 20% remaining battery health.

## Install on Linux
Move `battery_status.sh` into `/usr/lib/oco-agent/service-checks` and make it executable (simple `install -T -m 0755 -o root -g root ./battery_status.sh /usr/lib/oco-agent/service-checks/battery_status.sh` installation command via OCO package).

## Install on Windows
Move `battery_status.cmd` into `C:\Program Files\OCO Agent\service-checks`.
Move `battery_status.ps1` into `C:\Program Files`.
You can use simple `copy` commands in an OCO package.

## Reporting
Use the following report on the server for an overview over all devices:
```
SELECT
    c.id AS computer_id,
    c.hostname AS 'Computer',

    COALESCE((
        SELECT du.username
        FROM domain_user_logon dl
        INNER JOIN domain_user du
            ON du.id = dl.domain_user_id
        WHERE dl.computer_id = c.id
        GROUP BY dl.domain_user_id, du.username
        ORDER BY
            COUNT(*) DESC,
            MAX(dl.timestamp) DESC,
            du.username ASC
        LIMIT 1
    ), '-') AS 'Anmeldename',

    c.model AS 'Modell',

    CASE cs.status
        WHEN 1 THEN '🟠 WARNING'
        WHEN 2 THEN '🔴 CRITICAL'
    END AS 'Akkustatus',

    CASE
        WHEN LOCATE('Akkugesundheit: ', cs.details) > 0
        THEN CAST(
            REPLACE(
                SUBSTRING_INDEX(
                    SUBSTRING_INDEX(
                        cs.details,
                        'Akkugesundheit: ', -1
                    ),
                    ' %', 1
                ),
                ',', '.'
            ) AS DECIMAL(6,2)
        )
        ELSE NULL
    END AS 'Akkugesundheit (%)',

    cs.details AS 'Messdetails',
    cs.timestamp AS 'Status seit',
    cs.updated AS 'Letzte Servicemeldung',
    c.last_ping AS 'Letzter Agent-Kontakt'

FROM computer_service cs

INNER JOIN computer c
    ON c.id = cs.computer_id

INNER JOIN (
    SELECT
        computer_id,
        MAX(id) AS latest_id
    FROM computer_service
    WHERE name = 'Akkuzustand'
    GROUP BY computer_id
) latest
    ON latest.latest_id = cs.id

WHERE cs.status IN (1, 2)

ORDER BY
    cs.status DESC,
    c.hostname ASC;
```
