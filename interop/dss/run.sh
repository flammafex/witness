#!/usr/bin/env bash
set -euo pipefail

usage() {
    printf '%s\n' "$*" \
        "Usage: $0 [-o] build" \
        "       $0 [-o] verify --ers FILE --file ORIGINAL --trust CERT [--trust CERT ...] [--validation-time ISO8601] [--report-dir DIR]" >&2
    exit 2
}

# The Docker --mount argument is CSV; quote path fields (including any commas).
bind_mount() {
    printf 'type=bind,"source=%s","target=%s"%s' \
        "${1//\"/\"\"}" "${2//\"/\"\"}" "${3:-}"
}

project=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
image=maven:3.9-eclipse-temurin-21
offline=false
if [[ ${1:-} == -o ]]; then
    offline=true
    shift
fi
mode=${1:-}
case $mode in
    build|verify) shift ;;
    *) usage 'Expected build or verify.' ;;
esac
if [[ $mode == build && $# -ne 0 ]]; then
    usage 'Unexpected build arguments.'
fi

run_mounts=()
cli=(verify)
ers=false
original=false
trust=false
time=false
report_dir=
input=0
while [[ $# -gt 0 ]]; do
    flag=$1
    value=${2:-}
    [[ -n $value && $value != --* ]] || usage "Missing value for $flag"
    shift 2
    case $flag in
        --ers|--file|--trust)
            case $flag in
                --ers) [[ $ers == false ]] || usage "Duplicate option: $flag"; ers=true ;;
                --file) [[ $original == false ]] || usage "Duplicate option: $flag"; original=true ;;
                --trust) trust=true ;;
            esac
            [[ -f $value && -r $value ]] || usage "Not a readable file: $value"
            base=$(basename -- "$value")
            parent=$(cd -- "$(dirname -- "$value")" && pwd -P)
            input=$((input + 1))
            target="/inputs/$input/$base"
            run_mounts+=(--mount "$(bind_mount "$parent/$base" "$target" ,readonly)")
            cli+=("$flag" "$target")
            ;;
        --validation-time)
            [[ $time == false ]] || usage "Duplicate option: $flag"
            time=true
            cli+=("$flag" "$value")
            ;;
        --report-dir)
            [[ -z $report_dir ]] || usage "Duplicate option: $flag"
            report_dir=$value
            ;;
        *) usage "Unknown option: $flag" ;;
    esac
done
if [[ $mode == verify ]]; then
    [[ $ers == true && $original == true && $trust == true ]] ||
        usage '--ers, --file and at least one --trust are required.'
    if [[ -n $report_dir ]]; then
        mkdir -p -- "$report_dir"
        report_dir=$(cd -- "$report_dir" && pwd -P)
        run_mounts+=(--mount "$(bind_mount "$report_dir" /reports)")
        cli+=(--report-dir /reports)
    fi
fi

mkdir -p -- "$project/.m2"
scratch=$(mktemp -d "$project/.build.XXXXXX")
trap 'rm -rf -- "$scratch"' EXIT

owner="$(id -u):$(id -g)"
docker_flags=(--rm --user "$owner")
maven_args=(-B -q -ntp -Dstyle.color=never -Dmaven.repo.local=/cache/repository
    -Dwitness.build.directory=/build)
if [[ $offline == true ]]; then
    docker_flags+=(--pull=never --network=none)
    maven_args+=(-o)
fi

# Never give the dependency-resolving container access to evidence or reports.
docker run "${docker_flags[@]}" --entrypoint mvn \
    --mount "$(bind_mount "$project/pom.xml" /project/pom.xml ,readonly)" \
    --mount "$(bind_mount "$project/src" /project/src ,readonly)" \
    --mount "$(bind_mount "$project/.m2" /cache)" \
    --mount "$(bind_mount "$scratch" /build)" \
    "$image" "${maven_args[@]}" -f /project/pom.xml package >&2

if [[ $mode == verify ]]; then
    # No network even when the initial build ran online. Only reports are writable.
    docker run --rm --user "$owner" --pull=never --network=none --read-only --entrypoint java \
        --mount "$(bind_mount "$scratch" /build ,readonly)" \
        "${run_mounts[@]}" "$image" -jar /build/witness-dss-verifier.jar "${cli[@]}"
fi
