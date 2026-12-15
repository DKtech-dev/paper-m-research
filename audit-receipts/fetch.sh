#!/bin/bash
set -eu
umask 077
mkdir -p "$1"
cd "$1"
repo=https://raw.githubusercontent.com/ArielCyber/cloud_log_sampling/18d3f248f4def592f4e86152c3fcb54506fbcbf6
get_public_input() {
  if test ! -e "$2";then curl --proto '=https' --proto-redir '=https' -fsSL --retry 2 "$1" -o "$2.part"; mv -n "$2.part" "$2";fi
}
get_public_input "$repo/TrainOn/base_a.zip" base.zip
get_public_input "$repo/TestOn/labeled_cloudtrail_a.zip" test.zip
get_public_input https://raw.githubusercontent.com/logpai/loghub/dd61d0952749ee7963bde24220d1be5ede023033/OpenSSH/OpenSSH_2k.log_structured.csv ssh.csv
get_public_input https://archive.ics.uci.edu/static/public/542/internet+firewall+data.zip firewall.zip
get_public_input https://ndownloader.figshare.com/files/5976042 kdd.gz
