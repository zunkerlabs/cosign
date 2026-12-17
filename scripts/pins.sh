# Every external component that Cosign is built and tested against, by commit.
# Sourced by build-deps.sh. Cargo.toml pins the Post crates to POST_REV too.

# zcash/zcash-devtool PR #283 (branch pq-multisig).
DEVTOOL_REPO=https://github.com/zcash/zcash-devtool
DEVTOOL_REV=23870ea42590c95502f5fc0ba50c7a698e7f434a
# The librustzcash revision that this devtool commit has to build against.
LIBRUSTZCASH_REV=ce4f4a9d616687f557ce1a161de11be59e385c20
# zunkerlabs/post: the client crate, and the Mailbox Server for tests.
POST_REPO=https://github.com/zunkerlabs/post
POST_REV=d5907964732e6ca90a6e2d938ddcb41b3be2410f
# Regtest only. Zebra v8.0.0 is the version that devtool's tests name.
ZEBRA_REPO=https://github.com/ZcashFoundation/zebra
ZEBRA_REV=55fd7f7536649fa1dda1fb5dd61523ceb9c306cc
LIGHTWALLETD_REPO=https://github.com/zcashlabs/lightwalletd
LIGHTWALLETD_REV=8e77e2518aa668c4c0e65ca37405a267ea8bef69
