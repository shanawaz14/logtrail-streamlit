# LogTrail Streamlit deployment

A Streamlit interface for analyzing SSH and web authentication logs. The sample logs in `data/` are synthetic. Uploaded evidence and generated reports are stored in temporary folders scoped to each browser session.

## Deploy on Streamlit Community Cloud

1. Upload the contents of this folder to a GitHub repository.
2. At https://share.streamlit.io, choose **Create app**.
3. Select the repository and its `main` branch.
4. Set the app file to `gui.py`, then deploy.

The application URL appears after Streamlit finishes building the app. This bundle intentionally excludes local uploads, generated reports, virtual environments, and large archive files.