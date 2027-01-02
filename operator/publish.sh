#!/bin/bash
# Publishes the images that the workflow Build made and tested, as one for both kinds of processors.
#   operator/publish.sh DIR IMAGE VERSION true|false
# DIR has kvguard-operator-ARCH.tar.gz. The last word says whether this is also the tag latest.
set -euo pipefail
dir=$1 image=$2 version=$3 latest=$4
parts=()
for arch in amd64 arm64; do
	gunzip -c "$dir/kvguard-operator-$arch.tar.gz" | docker load
	docker tag "kvguard-operator:$arch" "$image:$version-$arch"
	docker push -q "$image:$version-$arch"
	parts+=("$image:$version-$arch")
done
tags=(-t "$image:$version")
[ "$latest" != true ] || tags+=(-t "$image:latest")
docker buildx imagetools create "${tags[@]}" "${parts[@]}"
