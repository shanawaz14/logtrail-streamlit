# LogTrail

LogTrail analyzes SSH and web authentication logs. The sample logs in `data/` are synthetic. Uploaded evidence and generated reports use temporary folders scoped to each browser session.

## Deploy on Render

1. Create a new Blueprint on Render and connect the private GitHub repository `logtrail-streamlit`.
2. Install Render's GitHub App with access limited to this repository.
3. Render reads `render.yaml` and builds the free Python web service.

The free service sleeps after 15 minutes without traffic and uses ephemeral storage. Uploaded files and generated reports are temporary.
