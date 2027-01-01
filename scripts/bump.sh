#!/usr/bin/env bash
# Manage the project version in src/watchdoggy/__init__.py and pyproject.toml.
#
# Usage:
#   scripts/bump.sh major|minor|patch|X.Y.Z   edit the version in both files
#   scripts/bump.sh commit                    commit the pending version bump
#   scripts/bump.sh tag [--push]             tag HEAD as vX.Y.Z, optionally pushing it
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

INIT_FILE="src/watchdoggy/__init__.py"
PYPROJECT_FILE="pyproject.toml"
TAG_PREFIX="v"

usage() {
    echo "usage: $0 major|minor|patch|X.Y.Z" >&2
    echo "       $0 commit" >&2
    echo "       $0 tag [--push]" >&2
    exit 2
}

die() {
    echo "error: $*" >&2
    exit 1
}

# Print the version declared in a file on stdin, or nothing.
init_version() {
    sed -n 's/^__version__ = "\([0-9]\+\.[0-9]\+\.[0-9]\+\)"$/\1/p'
}

pyproject_version() {
    sed -n '0,/^version = "\([0-9]\+\.[0-9]\+\.[0-9]\+\)"$/s//\1/p' | head -n 1
}

# Rewrite the version line in a file on stdin.
set_init_version() {
    sed -E "s/^(__version__ = \")${1//./\\.}(\")$/\1${2//./\\.}\2/"
}

set_pyproject_version() {
    sed -E "0,/^version = \"${1//./\\.}\"$/s//version = \"${2//./\\.}\"/"
}

# The version in the working tree, after checking both files agree.
working_version() {
    local init pyproject
    init="$(init_version <"$INIT_FILE")"
    pyproject="$(pyproject_version <"$PYPROJECT_FILE")"
    [[ -n "$init" ]] || die "could not find __version__ in $INIT_FILE"
    [[ -n "$pyproject" ]] || die "could not find version in $PYPROJECT_FILE"
    [[ "$init" == "$pyproject" ]] || die "$INIT_FILE says $init but $PYPROJECT_FILE says $pyproject"
    echo "$init"
}

# The version committed at HEAD.
head_version() {
    git show "HEAD:$INIT_FILE" | init_version
}

cmd_bump() {
    local bump="$1" current major minor patch next
    current="$(working_version)"
    IFS=. read -r major minor patch <<<"$current"

    case "$bump" in
        major) next="$((major + 1)).0.0" ;;
        minor) next="$major.$((minor + 1)).0" ;;
        patch) next="$major.$minor.$((patch + 1))" ;;
        *)
            if [[ ! "$bump" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
                echo "error: expected major, minor, patch or an explicit X.Y.Z version, got '$bump'" >&2
                exit 2
            fi
            next="$bump"
            ;;
    esac

    if [[ "$next" == "$current" ]]; then
        die "version is already $current"
    fi

    set_init_version "$current" "$next" <"$INIT_FILE" >"$INIT_FILE.tmp" && mv "$INIT_FILE.tmp" "$INIT_FILE"
    set_pyproject_version "$current" "$next" <"$PYPROJECT_FILE" >"$PYPROJECT_FILE.tmp" && mv "$PYPROJECT_FILE.tmp" "$PYPROJECT_FILE"

    echo "$current -> $next"
}

# Stage only the version line of a file, leaving any other uncommitted edits in
# the working tree. Stages HEAD's content with the version replaced.
stage_version() {
    local file="$1" old="$2" new="$3" mode content
    mode="$(git ls-files --format='%(objectmode)' -- "$file")"
    [[ -n "$mode" ]] || die "$file is not tracked"
    if [[ "$file" == "$INIT_FILE" ]]; then
        content="$(git show "HEAD:$file" | set_init_version "$old" "$new")"
    else
        content="$(git show "HEAD:$file" | set_pyproject_version "$old" "$new")"
    fi
    blob="$(printf '%s\n' "$content" | git hash-object -w --stdin)"
    git update-index --cacheinfo "$mode,$blob,$file"
}

cmd_commit() {
    local version committed
    version="$(working_version)"
    committed="$(head_version)"
    [[ -n "$committed" ]] || die "could not find __version__ in HEAD:$INIT_FILE"

    git diff --cached --quiet || die "there are staged changes; commit or unstage them first"

    if [[ "$committed" == "$version" ]]; then
        die "no pending version bump: HEAD is already $version"
    fi

    stage_version "$INIT_FILE" "$committed" "$version"
    stage_version "$PYPROJECT_FILE" "$committed" "$version"
    git diff --cached --quiet && die "nothing to commit for version $version"

    git commit -m "chore: bump version to $version"
    echo "committed version $version"
}

cmd_tag() {
    local push="${1:-}" version tag remote branch
    [[ -z "$push" || "$push" == "--push" ]] || usage

    version="$(head_version)"
    [[ -n "$version" ]] || die "could not find __version__ in HEAD:$INIT_FILE"
    [[ "$(working_version)" == "$version" ]] || die "the working tree is on a different version; commit the bump first"

    tag="$TAG_PREFIX$version"
    if git rev-parse -q --verify "refs/tags/$tag" >/dev/null; then
        die "tag $tag already exists"
    fi
    git tag -a "$tag" -m "Release $tag"
    echo "tagged $(git rev-parse --short HEAD) as $tag"

    if [[ "$push" == "--push" ]]; then
        branch="$(git branch --show-current)"
        [[ -n "$branch" ]] || die "detached HEAD; nothing to push"
        remote="$(git config "branch.$branch.remote")"
        [[ -n "$remote" ]] || die "branch $branch has no upstream; push it first with: git push -u origin $branch"
        git push
        git push "$remote" "refs/tags/$tag"
        echo "pushed $branch and $tag"
    fi
}

if [[ $# -lt 1 || $# -gt 2 ]]; then
    usage
fi

case "$1" in
    commit)
        [[ $# -eq 1 ]] || usage
        cmd_commit
        ;;
    tag)
        [[ $# -le 2 ]] || usage
        cmd_tag "${2:-}"
        ;;
    major | minor | patch | *[0-9]*.[0-9]*.[0-9]*)
        [[ $# -eq 1 ]] || usage
        cmd_bump "$1"
        ;;
    *)
        usage
        ;;
esac
