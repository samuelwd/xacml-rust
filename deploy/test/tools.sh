#!/bin/sh
# Downloads the tools for kubernetes.sh for x86_64 Linux into a folder, and checks their SHA-256.
#   sh deploy/test/tools.sh <folder>
set -eu
mkdir -p "$1"
cd "$1"
get() {
  curl --fail --silent --show-error --location --output "$1" "$2"
  echo "$3  $1" | sha256sum --check --quiet
}
get kind https://github.com/kubernetes-sigs/kind/releases/download/v0.33.0/kind-linux-amd64 aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d
get kubectl https://dl.k8s.io/release/v1.37.0/bin/linux/amd64/kubectl 6129359f4e1f3848a5572ccb0b26cf28b8ca08cef38c95a765b2f64a2c961a2f
get helm.tar.gz https://get.helm.sh/helm-v4.3.3-linux-amd64.tar.gz 6cdf79e68da335e67f615c89c9ff090ff4733dbfef5ee8fd5f93ffbdd7460656
get kubeconform.tar.gz https://github.com/yannh/kubeconform/releases/download/v0.8.0/kubeconform-linux-amd64.tar.gz 9bc2bffbf71f261128533edaf912153948b7ff238f9a531ae6d34466ec287883
tar -xzf helm.tar.gz --strip-components 1 linux-amd64/helm
tar -xzf kubeconform.tar.gz kubeconform
chmod +x kind kubectl
