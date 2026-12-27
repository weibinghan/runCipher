#!/usr/bin/bash

root_dir=$(dirname "$0")
root_dir=$(realpath "${root_dir}")/deps

cache_dir="${root_dir}/cache"
source_dir="${root_dir}/source"
local_dir="${root_dir}/local"

OPENSSL_VESION="openssl-3.6.5"

mkdir -p "${cache_dir}"
mkdir -p "${source_dir}"
mkdir -p "${local_dir}"

#openssl_url="https://github.com/openssl/openssl/releases/download/openssl-3.6.5/${OPENSSL_VESION}.tar.gz"
openssl_url="https://github.com/openssl/openssl/releases/download/${OPENSSL_VESION}/${OPENSSL_VESION}.tar.gz"
cache_openssl="${cache_dir}/${OPENSSL_VESION}.tar.gz"

if [ ! -f "${cache_openssl}" ];then
  wget -P "${cache_dir}" "${openssl_url}" || exit 1
fi

tar -xvzf "${cache_openssl}" -C "${source_dir}" || exit 1

cd "${source_dir}/${OPENSSL_VESION}" || exit 1

./config --prefix="${local_dir}"   -static || exit 1

make -j6  install
