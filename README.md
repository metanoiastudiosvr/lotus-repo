# Lotus Store: developers' own releases

An app repository for the **Lotus Store** on Heion OS: open-source apps that their own
developers publish on GitHub, signed with their own keys. It is a standard
[F-Droid index v2](https://f-droid.org/docs/All_About_Descriptions_Graphics_and_Screenshots/)
repository, so any F-Droid client can use it too.

- **Address:** `https://metanoiastudiosvr.github.io/lotus-repo/repo`
- **Signing certificate (SHA-256):**
  `51713c14c6d6cad83c703d3867cea519bac5d3b5b057db4f7fece29c5e0c4310`

Add it to an F-Droid client with:
`https://metanoiastudiosvr.github.io/lotus-repo/repo?fingerprint=51713c14c6d6cad83c703d3867cea519bac5d3b5b057db4f7fece29c5e0c4310`

## How an app gets in

1. **The first version is reviewed by us.** We read the project, install and try the
   release, check it isn't a lookalike of another app (name, icon), and record the
   SHA-256 of the certificate it is signed with. The app is then added to
   [`apps.toml`](apps.toml) with that key pinned. Ask for an app by opening an issue.
2. **Updates follow the developer.** A bot ([`.github/workflows/publish.yml`](.github/workflows/publish.yml))
   runs daily and on every change here. For each listed app it reads the GitHub
   releases and takes in a new one by itself only if:
   - it is a stable release (not a draft or a pre-release);
   - the APK is one of the release's own files, fetched over HTTPS, under the size limit;
   - the APK verifies with Android's `apksigner`, has exactly one signer, and that
     signer is the pinned key (a new key, even a rotation, goes back to review);
   - its package is the listed one, and it isn't a debuggable build;
   - its versionCode isn't lower than the newest one already listed (so an old,
     vulnerable build can't be pushed as an update);
   - it isn't on the revoke list.
3. **Pulling a bad app:** [`revoked.txt`](revoked.txt) lists apps or versions pulled from
   the repository (malware, a stolen key, privacy, a security hole). A pulled version is
   never listed, and the list is signed inside `entry.jar` so the Lotus Store can warn
   anyone who already has it.

What the bot has taken in is kept in [`state.json`](state.json), which it commits back.
The index is signed (`entry.jar`, JAR signing with SHA-256 and RSA, as F-Droid signs
its own) with a key held only as this repository's Actions secret.

## Files

- `apps.toml`: the reviewed apps and their pinned keys.
- `revoked.txt`: the revoke list.
- `bot/lotus_repo.py`: the generator (Python, standard library only), and `bot/tests/`.
- `state.json`: what the bot accepted (written by the bot).

The apps belong to their developers and keep their own licences; this repository only
lists their releases.
