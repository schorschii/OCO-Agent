#!/bin/bash
export LC_ALL=C
state=/var/lib/battery_status
cache=$state/result
prefix=/org/freedesktop/UPower/devices/battery_

emit() {
    printf '%s "Akkuzustand" - %s\n' "$1" "$2"
}

measure() {
    local devices device output remaining deadline data= count=0 rc
    if ! command -v upower >/dev/null; then
        printf '3 UPower ist nicht installiert.'
        return
    fi

    deadline=$((SECONDS + 8))
    devices=$(timeout -k 1 8 upower -e)
    rc=$?
    if (( rc != 0 )); then
        query_error "$rc" 'Geräteliste'
        return
    fi

    local -A seen=()
    while IFS= read -r device; do
        [[ $device =~ ^${prefix}[A-Za-z0-9_]{1,128}$ ]] || continue
        [[ ${seen[$device]+yes} ]] && continue
        seen[$device]=1
        if (( ++count > 32 )); then
            printf '3 Zu viele UPower-Akkugeräte.'
            return
        fi
        remaining=$((deadline - SECONDS))
        if (( remaining <= 0 )); then
            query_error 124 'Akkudaten'
            return
        fi
        output=$(timeout -k 1 "$remaining" upower -i "$device")
        rc=$?
        if (( rc != 0 )); then
            query_error "$rc" "${device#"$prefix"}"
            return
        fi
        output=${output//$'\n'/$'\n '}
        data+=$'\n@ '${device#"$prefix"}$'\n '$output
    done <<< "$devices"

    awk '
        function trim(text) {
            sub(/^[[:space:]]+/, "", text)
            sub(/[[:space:]]+$/, "", text)
            return text
        }
        # Fixed-point input keeps comparisons exact at 20 and 50 percent.
        # Units are one billionth of a Wh (or of one percentage point).
        # -1 means malformed, -2 means unavailable.
        function fixed(text, unit,   part, n) {
            if (text == "") return -2
            if (unit == "Wh") {
                if (!sub(/[[:space:]]+Wh$/, "", text)) return -1
            } else if (!sub(/[[:space:]]*%$/, "", text)) return -1
            if (text !~ /^[0-9]+([.,][0-9]+)?$/) return -1
            n = split(text, part, /[.,]/)
            if (length(part[1]) > 4 || (n == 2 && length(part[2]) > 9)) return -1
            return part[1] * 1000000000 + substr(part[2] "000000000", 1, 9)
        }
        function german(value, places,   text) {
            text = sprintf("%.*f", places, value)
            sub(/\./, ",", text)
            return text
        }
        function mwh(value,   digits, groups) {
            digits = sprintf("%.0f", value / 1000000)
            while (length(digits) > 3) {
                groups = "." substr(digits, length(digits) - 2) groups
                digits = substr(digits, 1, length(digits) - 3)
            }
            return digits groups
        }
        function classify(full, design) {
            if (5 * full < design) return 2
            if (2 * full <= design) return 1
            return 0
        }
        function finish_device(   full, design, capacity, eligible) {
            if (name == "") return
            if (duplicate) {
                failures++
                entries = entries " | " name ": mehrdeutige UPower-Felder"
                return
            }
            if (fields["power supply"] == "no" || fields["present"] == "no" ||
                fields["rechargeable"] == "no") return
            eligible = fields["power supply"] == "yes" && fields["present"] == "yes" &&
                       fields["rechargeable"] == "yes"
            if (!eligible) {
                failures++
                entries = entries " | " name ": Systemzugehörigkeit, Präsenz oder Aufladbarkeit unklar"
                return
            }
            count++
            full = fixed(fields["energy-full"], "Wh")
            design = fixed(fields["energy-full-design"], "Wh")
            if (full > 0 && design > 0) {
                total_full += full
                total_design += design
                absolute++
                entries = entries " | " name ": " german(100 * full / design, 2) " %"
                return
            }
            capacity = fixed(fields["capacity"], "%")
            # UPower can initialize Capacity to 100 without a measured value.
            if (full != -1 && design != -1 && capacity > 0 && capacity < 100000000000) {
                relative = capacity
                entries = entries " | " name ": " german(capacity / 1000000000, 2) " % (UPower capacity)"
            } else {
                entries = entries " | " name ": keine belastbaren Kapazitätsdaten"
            }
        }
        /^@ / {
            finish_device()
            for (key in fields) delete fields[key]
            duplicate = 0
            name = substr($0, 3)
            next
        }
        name != "" {
            colon = index($0, ":")
            if (!colon) next
            key = trim(substr($0, 1, colon - 1))
            if (key ~ /^(power supply|present|rechargeable|energy-full|energy-full-design|capacity)$/) {
                if (key in fields) duplicate = 1
                fields[key] = trim(substr($0, colon + 1))
            }
        }
        END {
            finish_device()
            if (!count && !failures) {
                print "3 Kein vorhandener wiederaufladbarer Systemakku gefunden."
            } else if (!failures && count == absolute) {
                printf "%d %sAkkugesundheit: %s %% | Vollladekapazität: %s Wh (%s mWh) | Design-Kapazität: %s Wh (%s mWh)%s\n",
                    classify(total_full, total_design), (count > 1 ? "Gesamt: " : ""),
                    german(100 * total_full / total_design, 2),
                    german(total_full / 1000000000, 3), mwh(total_full),
                    german(total_design / 1000000000, 3), mwh(total_design),
                    (count > 1 ? entries : "")
            } else if (!failures && count == 1 && relative > 0) {
                printf "%d Akkugesundheit: %s %% | Quelle: UPower capacity | Absolute Kapazitäten nicht verfügbar.\n",
                    classify(relative, 100000000000), german(relative / 1000000000, 2)
            } else {
                print "3 Akkugesundheit nicht zuverlässig ermittelbar." entries
            }
        }
    ' <<< "$data"
}

query_error() {
    case $1 in
        124|137) printf '3 Zeitlimit bei UPower-Abfrage erreicht (%s).' "$2" ;;
        *) printf '3 UPower-Abfrage fehlgeschlagen (%s).' "$2" ;;
    esac
}

cached() {
    local now=$1 size epoch status detail ttl payload
    local -a record
    [[ -f $cache && ! -L $cache && -O $cache ]] || return 1
    size=$(stat -c '%a %s' -- "$cache") || return 1
    [[ $size =~ ^600\ ([1-9][0-9]{0,3})$ ]] || return 1
    mapfile -t record < "$cache" || return 1
    [[ ${#record[@]} == 1 ]] || return 1
    payload=${record[0]}
    [[ $payload =~ ^1\ ([1-9][0-9]{0,11})\ ([0-3])\ (.+)$ ]] || return 1
    epoch=${BASH_REMATCH[1]} status=${BASH_REMATCH[2]} detail=${BASH_REMATCH[3]}
    [[ ! $detail =~ [[:cntrl:]\"\'\\] ]] || return 1
    ttl=86400 # cache 1 day for all statuses
    (( epoch <= now && now - epoch < ttl )) || return 1
    emit "$status" "$detail"
}

check() {
    local now stamp result status detail payload temp
    mkdir -p -- "$state" || return 1
    [[ -d $state && ! -L $state && -O $state ]] || return 1
    [[ ! -L $state/check.lock ]] || return 1
    if [[ -e $state/check.lock ]]; then
        [[ -f $state/check.lock && -O $state/check.lock ]] || return 1
    fi
    exec 9>>"$state/check.lock" || return 1
    if ! flock -w 12 9; then
        emit 3 'Cache-Sperre nicht verfügbar.'
        return
    fi

    now=$(date -u +%s) || return 1
    cached "$now" && return 0
    result=$(measure) || result='3 Akkudaten konnten nicht verarbeitet werden.'
    [[ $result =~ ^[0-3]\ .+ && ! $result =~ [[:cntrl:]\"\'\\] ]] || return 1

    now=$(date -u +%s) || return 1
    stamp=$(date -u -d "@$now" '+%Y-%m-%d %H:%M UTC') || return 1
    status=${result%% *}
    detail="${result#* } | Gemessen: $stamp"
    payload="1 $now $status $detail"
    temp=$(mktemp "$state/.result.XXXXXXXX") || return 1
    if ! printf '%s\n' "$payload" > "$temp" || ! mv -fT -- "$temp" "$cache"; then
        rm -f -- "$temp"
        return 1
    fi
    emit "$status" "$detail"
}

# OCO reads stderr together with stdout. Keep diagnostics inside one service line.
check 2>/dev/null || emit 3 'Lokaler Akku-Cache ist nicht verfügbar oder konnte nicht aktualisiert werden.'
