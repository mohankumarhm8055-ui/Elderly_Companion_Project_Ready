ELDERLY COMPANION & WELLNESS CHECK-IN APP

Run locally on Windows:
1. Install Python 3.11 or newer.
2. Open Anaconda Prompt or Command Prompt.
3. Change directory to this folder:
   cd /d D:\Elderly_Companion_Project
4. Install dependencies:
   pip install -r requirements.txt
5. Start the app:
   python app.py
6. Open http://127.0.0.1:5000 in your browser.

Create two accounts for testing:
- Register one account as Elderly.
- Register another account as Caregiver.
- Log in as caregiver and link the elderly account using the elderly account email.
- Log in as elderly and submit a wellness check-in or SOS alert.
- Log in as caregiver to view updates and notifications.

Deployment:
This folder is structured for a Python web host that supports Flask and Gunicorn.
Set a strong SECRET_KEY environment variable before public deployment.
The default database is SQLite (elderly.db). On hosting platforms, check whether
the filesystem is persistent; some free hosts erase local files on restart/redeploy.
For real personal data, use HTTPS, secure secrets, persistent storage, backups,
and review privacy/security requirements before inviting real users.
