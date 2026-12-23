#!/usr/bin/env bash
# Install the pinned toolchain without sudo, outside the checkout.
set -euo pipefail
umask 077
: "${LAB_DIR:?Set by restore.sh}"
mkdir -p "$LAB_DIR/tools"
cd "$LAB_DIR/tools"
root=$PWD
if [[ ! -f rust/.complete ]]; then
  for component in cargo rust-std rustc; do
    case $component in
      cargo) hash=7373132c13e394755d15f01bda4374af59b4daef01b12a83cb3df3f3be38e289 ;;
      rust-std) hash=0aaeffba85359503f874315cd08e0ae8490275d14b41470d36d4fa57fd085916 ;;
      rustc) hash=92a5c532b9e87912190128704e0d65825912e3b08a6ee9203c4068d6d1df62c4 ;;
    esac
    name=$component-1.85.1-x86_64-unknown-linux-gnu
    file=$name.tar.xz
    if ! echo "$hash  $file" | sha256sum -c --status 2>/dev/null; then
      curl -fsSL --retry 3 --proto '=https' --proto-redir '=https' "https://static.rust-lang.org/dist/$file" -o "$file"
    fi
    echo "$hash  $file" | sha256sum -c -
    tar xf "$file"
    "$name/install.sh" --prefix="$root/rust" --disable-ldconfig
    rm -rf -- "$name"
  done
  touch rust/.complete
fi

if [[ ! -f sysroot/.complete ]]; then
  mkdir -p lists/partial sysroot lib
  echo 'deb https://deb.debian.org/debian trixie main' > sources.list
  apt=(apt-get -o "Dir::Etc::sourcelist=$root/sources.list" -o Dir::Etc::sourceparts=-
       -o "Dir::State::lists=$root/lists" -o "Dir::Cache=$root" -o Acquire::Languages=none)
  "${apt[@]}" update --error-on=any
  scratch=$(mktemp -d "$root/packages.XXXXXXXX")
  (cd "$scratch"
   "${apt[@]}" download libmariadb-dev libsqlite3-dev libmariadb3 libsqlite3-0
   for deb in ./*.deb; do dpkg-deb -x "$deb" "$root/sysroot"; done)
  for library in mariadb sqlite3; do
    test -e "sysroot/usr/lib/x86_64-linux-gnu/lib$library.so"
    ln -sf "$root/sysroot/usr/lib/x86_64-linux-gnu/lib$library.so" "lib/lib$library.so"
  done
  touch sysroot/.complete
fi
cat > "$LAB_DIR/build-env.sh" <<ENV
export PATH="$root/rust/bin:/opt/codex/runtimes/codex-primary-runtime/dependencies/node/bin:\$PATH"
export CARGO_HOME="$root/cargo"
export CARGO_BUILD_JOBS=4
export CARGO_TARGET_DIR="$LAB_DIR/target"
export POLICY_MARIADB_INCLUDE="$root/sysroot/usr/include/mariadb"
export LIBRARY_PATH="$root/lib"
export LD_LIBRARY_PATH="$root/sysroot/usr/lib/x86_64-linux-gnu\${LD_LIBRARY_PATH:+:\$LD_LIBRARY_PATH}"
export PKG_CONFIG_PATH="$root/sysroot/usr/lib/x86_64-linux-gnu/pkgconfig"
export PKG_CONFIG_SYSROOT_DIR="$root/sysroot"
export npm_config_cache="$root/npm"
ENV
