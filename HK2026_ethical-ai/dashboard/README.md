# Browser dashboard

Start the Lexar Docker stack first, then run `python3 dashboard/server.py` from the app directory. Open http://127.0.0.1:19444. The UI binds to loopback and proxies only the dashboard's API routes to localhost port 19443. No Node packages or additional Python dependencies are required.

The dashboard reads health, storage, integrity and access audit. It supports signed JSON upload, forensic lookup, subject status, and explicitly authorized decryption, verification and key erasure. Credentials are submitted only to the local backend and cleared from the form after a request.
