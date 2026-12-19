#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Passed in full to bash -c. After the delegate returns use only builtins,
# preopened descriptors, and procfs/sysfs, before returning to the waiting parent.
set -u
record() {
    printf '%s\n' "$1"
    printf '<5>sleeptrace resume session=%s %s\n' "$sid" "$1" >&"$kmsg" || :
}

run() {
    local sid=$2 status path value kmsg
    exec {kmsg}>>dev/kmsg || return 125
    printf 'session=%s\n' "$sid" || return 125
    (exec -a systemd-sleep "/proc/self/fd/$1" suspend {kmsg}>&- >&2)
    status=$?
    record "delegate_status=$status"
    for path in sys/power/mem_sleep sys/power/pm_async sys/power/suspend_stats/{success,fail,last_failed_dev,last_failed_step} proc/uptime; do
        value=''
        if [[ -r $path ]] && { IFS= read -r value <"$path" || [[ -n $value ]]; }; then
            record "${path##*/}=$value"
        fi
    done
    return "$status"
}
run "$@"
