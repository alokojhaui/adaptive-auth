PRIVACY = r"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Privacy notice</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>body{font-family:system-ui,Segoe UI,Arial,sans-serif;max-width:760px;margin:30px auto;padding:0 16px;line-height:1.55;color:#1d2433}
h1{color:#1f3a5f}h2{color:#2e5c8a;margin-top:28px}.note{background:#fff3d6;padding:10px 14px;border-radius:8px}
table{border-collapse:collapse;width:100%}td,th{border:1px solid #d5dbe6;padding:8px;text-align:left;vertical-align:top;font-size:14px}</style></head><body>
<h1>Privacy notice</h1><p><small>Version __VERSION__</small></p>
<p class="note">This is a template written for a demo project. If you run this for real users, have a qualified
lawyer review it for your country (for example India's DPDP Act 2023, or GDPR if you serve people in the EU).</p>

<h2>Who we are</h2><p>__OPERATOR__ operates this login service. Questions or requests: <b>__CONTACT__</b>.</p>

<h2>What we collect and why</h2>
<table><tr><th>Data</th><th>Why</th></tr>
<tr><td>Email address, password (stored only as a salted hash)</td><td>To create and secure your account</td></tr>
<tr><td>IP address and the approximate country/city it maps to</td><td>To spot logins from unusual places</td></tr>
<tr><td>A device identifier (a browser fingerprint hash)</td><td>To recognise devices you normally use</td></tr>
<tr><td>Login time, outcome (allowed, extra check, blocked) and the reasons</td><td>To protect your account and show you your security activity</td></tr>
<tr><td>Your consent and its date</td><td>To record that you accepted this notice</td></tr></table>

<h2>Automated risk checks (how decisions are made)</h2>
<p>Each login is scored automatically by fixed rules plus a machine-learning model. The score looks at things like
a new device, a new country, impossible travel speed, repeated failed passwords, and the reputation of your IP address.
Low risk: you are let in. Medium risk: we email you a code. High risk: the login is blocked.</p>
<p><b>Please note:</b> in this demo version the model was trained on <b>synthetic (simulated) data</b>, not on real fraud
cases, so it can make mistakes. If you are challenged or blocked wrongly, you can finish the email check, or contact us at
__CONTACT__ and a person will review it. We do not use these scores for anything except login security.</p>

<h2>Who else receives data</h2>
<ul><li>Our email provider, to send you codes (your email address).</li>
<li>If enabled: AbuseIPDB, which receives the IP address of a login attempt to return a reputation score.</li>
<li>Our hosting provider, which stores the data on our behalf.</li></ul>
<p>We do not sell your data or use it for advertising.</p>

<h2>How long we keep it</h2>
<p>Login activity and risk records are deleted automatically after <b>__RETENTION__ days</b>.
Your account details are kept until you delete your account.</p>

<h2>Your rights</h2>
<p>When you are logged in you can, on the "My security activity" page:</p>
<ul><li><b>Download my data</b>: a copy of what we hold about you.</li>
<li><b>Delete my account</b>: permanently erases your account, login history and risk profile.</li></ul>
<p>You can also email __CONTACT__ to ask for access, correction or deletion, or to complain about how your data is used.</p>

<h2>Security</h2>
<p>Passwords are hashed, codes are short-lived, sessions use HTTP-only cookies, and login attempts are rate-limited.
No system is perfectly secure; tell us at once if you suspect a problem.</p>

<h2>Age and changes</h2>
<p>This service is not intended for children under 18. If we change this notice we will update the version above and ask you to accept it again where required.</p>
<p><a href="/">&larr; Back to login</a></p></body></html>"""
