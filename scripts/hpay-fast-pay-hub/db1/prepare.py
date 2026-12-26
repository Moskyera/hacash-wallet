"""Assemble the operator extension from an exact, pinned Hacash tree, outside HPAY."""
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import shutil

HERE = Path(__file__).resolve().parent
REVISION = (HERE.parents[2] / ".github/official-fullnode-revision").read_text().strip()


def edit(root, name, before, after):
    path = root / name
    body = path.read_text(encoding="utf-8")
    if body.count(before) != 1:
        raise ValueError(f"{name}: expected exactly one matching upstream anchor")
    path.write_text(body.replace(before, after), encoding="utf-8")


def assemble(source, dest):
    head = subprocess.check_output(["git", "-C", source, "rev-parse", "HEAD"], text=True).strip()
    if head != REVISION or head != "a22f7622971c9f514d2798e6738b2d88303725c4":
        raise ValueError("unreviewed Hacash revision")
    dest.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryFile() as archive:
        subprocess.run(["git", "-C", source, "archive", "--format=tar", head],
                       stdout=archive, check=True)
        archive.seek(0)
        with tarfile.open(fileobj=archive) as tar:
            tar.extractall(dest, filter="data")

    # Read the actual table used to construct the mainnet consensus instance.
    edit(dest, "mint/src/registry.rs", "impl Registry {", """impl Registry {
    pub fn hpay_codecs(&self) -> (Vec<u8>, Vec<u16>) {
        (self.wire_codecs.tx_types(), self.wire_codecs.action_kinds())
    }
""")
    # Keep upstream parsing, pool/consensus checks, error mapping and relay shared.
    tx = "mint/src/api/query/tx.rs"
    signature = "pub(crate) fn submit_transaction_handler(ctx: &ApiExecCtx, req: ApiRequest) -> ApiResponse {"
    edit(dest, tx, signature, signature + """
    submit_checked(ctx, req, |_| Ok(()))
}

pub fn submit_checked(
    ctx: &ApiExecCtx,
    req: ApiRequest,
    check: impl FnOnce(&ApiExecCtx) -> Result<(), &'static str>,
) -> ApiResponse {""")
    admission = "    if let Err(e) = ctx.node.submit_transaction(&pkg, false, only_pool) {"
    edit(dest, tx, admission, """    if let Err(e) = check(ctx) {
        return api_error(e);
    }
""" + admission)
    edit(dest, "mint/src/api/query/mod.rs", "mod tx;", "mod tx;\npub use tx::submit_checked;")
    edit(dest, "mint/src/api/mod.rs", "mod query;", "mod query;\npub use query::submit_checked;")

    # Check every configuration load, including the final one just before engine startup.
    edit(dest, "app/src/fullnode/config.rs", '    if let Ok(dir) = std::env::var("HACASH_DATA_DIR") {',
         """    if std::env::var_os("HACASH_DATA_DIR").is_some()
        || std::env::var("HACASH_DB_SYNC").as_deref() != Ok("1")
        || cfg.mint.chain_id.get() != 0 || cfg.engine.fast_sync
        || !cfg.server.enable || !cfg.server.listen_ip.is_loopback() || cfg.server.debug_routes
        || cfg.p2p.accept_nodes || cfg.p2p.listen_port != 0 || miner.enable || diamond_miner.enable
    {
        return sys::errf!("HPAY DB1 requires the dedicated mainnet config, local API, outbound P2P, no mining, full validation and HACASH_DB_SYNC=1");
    }
    if let Ok(dir) = std::env::var("HACASH_DATA_DIR") {""")
    shutil.copyfile(HERE / "hpay-db1-node.rs", dest / "app/src/bin/hpay-db1-node.rs")
    (dest / "simcore/tests").mkdir(exist_ok=True)
    shutil.copyfile(HERE / "db1_channels.rs", dest / "simcore/tests/db1_channels.rs")
    print(f"HPAY DB1 operator sources assembled from hacash/fullnode@{head}")


if __name__ == "__main__":
    assemble(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
