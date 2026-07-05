# PhishScope

PhishScope is a rule-based phishing email analyser built with Python and Flask.

The project was inspired by the Mastercard Cybersecurity Job Simulation on Forage, where I learned about phishing awareness, identifying security threats, and improving security training for different areas of a business.

## What the project does

Users can paste a suspicious email into the web app. The analyser checks the email and returns:

- Risk score
- Verdict: Safe, Suspicious, or Phishing
- Red flags found
- Suspicious domains
- Suspicious links
- Plain-English explanation

## Detection features

PhishScope checks for:

- Urgency and pressure language
- Credential or SSO requests
- Suspicious links
- Shortened URLs
- Fake brand domains
- Sender and Reply-To mismatch
- Corporate compliance phishing lures
- Hidden-link style phishing indicators
- Risky attachment language

## Technologies used

- Python
- Flask
- HTML
- CSS
- JavaScript
- BeautifulSoup
- tldextract

## Why I built this

After completing the Mastercard Cybersecurity Job Simulation, I wanted to apply what I learned by building a practical phishing detection tool.

This project helped me understand how phishing indicators can be converted into detection rules and how security awareness connects to real-world cyber defence.

## Ethical AI use

AI was used as a learning and debugging assistant during the development process. It helped me understand errors, improve logic, and structure the project, but the project was tested, reviewed, and adapted by me.

The goal was not to copy and paste blindly, but to use AI responsibly as a tool for learning and productivity.

## How to run the project

Install dependencies:

```bash
pip install -r requirements.txt