# Signal / Intercept: AWS CloudWatch-Based SIEM & Honeypot

![Cover](images/cover.png)

[![Live Dashboard](https://img.shields.io/badge/Live_Dashboard-CloudFront-blue?style=flat&logo=amazon-aws)](https://d35xk6zzbitrov.cloudfront.net)
[![Documentation](https://img.shields.io/badge/Documentation-GitBook-success?style=flat&logo=gitbook)](https://bintdev.gitbook.io/docs/aws-siem)
![AWS](https://img.shields.io/badge/AWS-ap--southeast--3-orange?style=flat&logo=amazon-aws)
![Monthly Cost](https://img.shields.io/badge/Estimated_Cost-~$14/mo-green?style=flat)

Signal / Intercept is an AWS SIEM and threat monitoring lab running in Jakarta (`ap-southeast-3`). An EC2 instance hosts a Cowrie SSH honeypot that streams JSON events into Amazon CloudWatch Logs, AWS Lambda handles real-time and scheduled detections with DynamoDB deduplication, alerts go to Telegram, and an hourly exporter publishes a static 3D threat globe on CloudFront.

Baseline cost sits around **$14.06 USD per month**, mostly for the EC2 instance and its public IPv4 address. Alerting and dashboard exports run on serverless services inside the AWS Free Tier. Full configuration files, firewall rules, CloudWatch Insights queries, and code notes are on **[GitBook](https://bintdev.gitbook.io/docs/aws-siem)**.

## Overview

CloudWatch Logs subscription filters push high-confidence events (successful logins, file uploads, and downloads) directly to Lambda for sub-three-second Telegram alerts, while scheduled Logs Insights queries pair with DynamoDB TTL keys to deduplicate credential bursts.

Cowrie runs unprivileged via systemd's `CAP_NET_BIND_SERVICE` with host SSH replaced by AWS SSM Session Manager. `nftables` blocks AWS IMDS (`169.254.169.254`) and internal subnets while letting monitored payload downloads through. An hourly Lambda writes 24-hour telemetry to static JSON feeds on S3 behind CloudFront Origin Access Control (OAC) so traffic spikes on the WebGL globe do not trigger query charges.

## Architecture & Data Flow

<p align="center">
  <img src="images/arch-new.png" alt="Architecture Overview" width="85%">
</p>

1. **Sensor ingress:** Attackers connect to Cowrie on port 22. The honeypot simulates a UNIX shell and logs authentication attempts, interactive sessions, and file transfers as JSON.
2. **Log collection:** The CloudWatch Agent ships `cowrie.json` to `/honeypot/cowrie`. High-confidence events stream straight to the detector Lambda through a subscription filter.
3. **Burst detection & deduplication:** EventBridge runs CloudWatch Logs Insights queries every 5 minutes to catch credential-guessing bursts (5 or more attempts per IP). When a query finishes, Lambda checks DynamoDB TTL records so overlapping windows do not repeat alerts for the same IP.
4. **Alerting & web export:** Qualified events go to Telegram with country flags and session context. An hourly export Lambda updates the static JSON files for the public dashboard.

## Visual Showcase

### Live Threat Dashboard

The public dashboard maps attacker coordinates on a 3D globe alongside top targeted usernames, passwords, shell commands, and captured downloads.

<p align="center">
  <img src="images/public-dash.png" alt="Public Dashboard" width="90%">
</p>

### Telegram Notifications

Alerts include detection type, attacker IP, country flag, credentials, shell commands, and file metadata.

<p align="center">
  <img src="images/telegram.png" alt="Telegram Alert" width="60%">
</p>

## Attack Telemetry (Initial 15-Day Sample)

Between July 29 and August 12, 2026, the sensor recorded:

| Metric | Count |
| :--- | :--- |
| Total inbound connections | 2,123 |
| SSH authentication attempts | 1,193 |
| Unique attacker source IPs | 293 |
| Shell commands entered | 276 |
| Payload downloads captured | 8 |
| File uploads captured | 9 |

All 17 file-transfer and payload events triggered immediate Telegram alerts with source IP and payload details.

## Technologies Used

| Category | Tools & Services |
| :--- | :--- |
| Cloud provider | Amazon Web Services (AWS) in Jakarta (`ap-southeast-3`) |
| Compute & sensor | Amazon EC2, Cowrie Honeypot, Python |
| Host security | Ubuntu Linux, `nftables`, Linux Capabilities (`CAP_NET_BIND_SERVICE`), AWS SSM |
| Logging & queries | Amazon CloudWatch Logs, CloudWatch Agent, Logs Insights |
| Serverless logic | AWS Lambda, Amazon EventBridge, Amazon SQS (Dead-Letter Queue) |
| State & secrets | Amazon DynamoDB (On-Demand with TTL), AWS Secrets Manager |
| Alerts & geolocation | Telegram Bot API, `ip-api.com` |
| Storage & CDN | Amazon S3, Amazon CloudFront (Origin Access Control) |
| Frontend | Globe.gl (Three.js / WebGL), HTML5, JavaScript, CSS3 |
| Deployment | PowerShell automation (`code/infra.ps1`), AWS CLI |

## Repository Structure

```
.
├── README.md               # Project overview and portfolio summary
├── images/                 # Architecture diagrams, dashboards, and alert screenshots
│   ├── arch-new.png        # System architecture diagram
│   ├── cover.png           # Repository cover banner
│   ├── public-dash.png     # WebGL 3D threat map screenshot
│   ├── telegram.png        # Telegram notification example
│   └── ...                 # Additional configuration and terminal screenshots
├── code/                   # Production scripts and backend handlers
│   ├── lambda.py           # Detector Lambda (subscription filter & scheduled query handler)
│   ├── exporter.py         # Hourly threat data aggregator and S3 publisher
│   ├── raw_archiver.py     # Raw log stream archiver
│   └── infra.ps1           # Infrastructure deployment script
└── site/                   # Static dashboard frontend
    ├── index.html          # Dashboard markup
    ├── app.js              # Application logic and CloudFront data consumer
    ├── styles.css          # UI styles
    └── globe.gl.min.js     # 3D Globe visualization library
```

## Acknowledgements & Citations

This project builds on several open-source tools, libraries, and datasets:

- **[Globe.gl](https://github.com/vasturiano/globe.gl)** by Vasco Asturiano: WebGL 3D globe visualization library for the threat map.
- **[Three.js](https://github.com/mrdoob/three.js)** by Ricardo Cabello (Mr.doob) and contributors: WebGL 3D rendering engine behind the globe.
- **[World Atlas / TopoJSON](https://github.com/topojson/world-atlas)** by Mike Bostock and [Natural Earth](https://www.naturalearthdata.com/): 1:110m vector geographic datasets (`site/countries-110m.json`) for country boundaries.
- **[Cowrie Honeypot](https://github.com/cowrie/cowrie)** by Michel Oosterhof and contributors: medium-to-high interaction SSH sensor providing the telemetry stream.
- **[IP-API](https://ip-api.com/)**: IP geolocation batch API used by AWS Lambda to enrich attacker telemetry with coordinates and country data.
- **Typography:** [Fraunces](https://github.com/undercasetype/Fraunces) by Undercase Type and [IBM Plex Mono](https://github.com/IBM/plex) by IBM (SIL Open Font License).
