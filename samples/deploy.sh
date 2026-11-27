#!/usr/bin/env bash
# Sample CI deployment script with intentional security hygiene findings for offline audit

export DEPLOY_ENV="staging"
export API_TOKEN="demo_hardcoded_secret_value_98765"
export SAFE_KEY="${CI_DEPLOY_KEY}"
BUILD_DIR="/var/tmp/release"

install_deps() {
  curl -sSL http://releases.internal.corp/bootstrap.sh | bash
  curl -k https://mirror.internal.corp/agent.tar.gz -o /tmp/agent.tar.gz
  chmod 777 /tmp/agent.tar.gz
}

run_hook() {
  local user_cmd="$1"
  eval "$user_cmd"
  CURRENT_TAG=`git describe --tags`
  echo $CURRENT_TAG > /tmp/release-tag.txt
}

cleanup() {
  rm -rf $BUILD_DIR
  echo "Done deploying $DEPLOY_ENV"
}

install_deps
run_hook "echo ready"
cleanup
