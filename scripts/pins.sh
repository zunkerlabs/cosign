# Every external component that Cosign is built and tested against, by commit.
# Sourced by build-deps.sh. Cargo.toml pins the Post crates to POST_REV too.

# zcash/zcash-devtool main, at the merge of PR #283 (threshold wallets). It builds
# against the released librustzcash crates from crates.io, with no git patches.
DEVTOOL_REPO=https://github.com/zcash/zcash-devtool
DEVTOOL_REV=8bb1378341765f2f0c88499a0b35581f24c905c1
# zunkerlabs/post: the client crate, and the Mailbox Server for tests.
POST_REPO=https://github.com/zunkerlabs/post
POST_REV=d5907964732e6ca90a6e2d938ddcb41b3be2410f
# Regtest only. Zebra v8.0.0 is the version that devtool's tests name.
ZEBRA_REPO=https://github.com/ZcashFoundation/zebra
ZEBRA_REV=55fd7f7536649fa1dda1fb5dd61523ceb9c306cc
LIGHTWALLETD_REPO=https://github.com/zcashlabs/lightwalletd
LIGHTWALLETD_REV=8e77e2518aa668c4c0e65ca37405a267ea8bef69
