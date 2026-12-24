# Deployment checklist

- [ ] Upload the contents of this folder to a GitHub repository.
- [ ] Confirm `data/` contains all four CSV files.
- [ ] Confirm `pq_tls_scanner.py` is present next to `app.py`.
- [ ] Do **not** upload `lab_key.pem` or other private keys. No private key is included in this package.
- [ ] Streamlit Community Cloud: choose `app.py` as the app entry point.
- [ ] Verify the dashboard loads before testing the optional live scanner.
- [ ] If live scanning is required, verify the host has OpenSSL 3.5+ with `X25519MLKEM768` support.

The saved-results dashboard does not depend on OpenSSL.
