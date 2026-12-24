"""Redme Shield — open-source AI hacking shield (Python 3.9+, zero dependencies, MIT License).
Security & Responsible Disclosure: support@redme.ai (https://redme.ai/.well-known/security.txt)

Zero-Copy 1-Command Setup (Auto-pairs with Redme Shield Pro / Ultra via Browser OAuth):

    npx redme-shield init
    # or: python3 redmeshield.py init

1-Line Quickstart (FastAPI / Starlette / ASGI & Flask / Django WSGI):

    from redmeshield import ShieldMiddleware, ShieldWSGIMiddleware

    app.add_middleware(ShieldMiddleware)          # FastAPI / Starlette / ASGI
    # app.wsgi_app = ShieldWSGIMiddleware(app.wsgi_app)  # Flask / Gunicorn WSGI

Connect Redme Shield Pro / Ultra in 1 Click (https://redme.ai/app?tab=shield):

    export REDME_SHIELD_URL="https://redme.ai"
    export REDME_SHIELD_KEY_ID="sk_..."
    export REDME_SHIELD_SECRET="shs_..."

Safety Guarantees:
  - Strict Fail-Open: never raises into your application; network timeouts never block user traffic.
  - Anti-SPOF Blast-Radius Guard: loopback/private IPs and overly broad CIDRs (< /20 IPv4, < /48 IPv6) are ignored.
  - Zero Secret Leakage: OAuth codes, tokens, JWTs, and API keys in query strings are redacted locally.
"""
from __future__ import annotations

import base64
import bisect
import hashlib
import hmac
import ipaddress
import json
import os
import queue
import random
import re
import secrets
import socket
import stat
import sys
import threading
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from email.utils import formatdate, parsedate_to_datetime

__all__ = [
    "Shield", "ShieldMiddleware", "ShieldWSGIMiddleware", "canonical_email", "collect_runtime_sbom", "email_hash",
    "rule_is_too_broad", "callback_host", "crawler_operators", "fetch_crawler_ranges", "CRAWLER_SNAPSHOT", "SDK_VERSION", "VERSION",
    "__version__",
]
# VERSION is the wire-compatible family tag sent in payloads since 6.0.0; SDK_VERSION is the exact release,
# reported in the User-Agent so a paired console can flag outdated installs. __version__ is the same release under the
# name Python tools look for (it is the version of the installed package).
VERSION = "6-oss"
SDK_VERSION = "6.5.2"
__version__ = SDK_VERSION

_MAX_RESP_BYTES = 4 * 1024 * 1024
# Input bounds (identical in the Node.js, Python and Go engines): every per-request string is cut to these lengths
# before any matching, so the cost of a request is bounded no matter what a client sends.
_MAX_PATH = 2048
_MAX_UA = 512
_MAX_AUTH = 4096
_MAX_QUERY = 4096
_MAX_EMAIL = 320
_MAX_XFF = 1024
# E-mail addresses are compared in one canonical spelling (see canonical_email).
# Mailbox providers that deliver `name+anything@` to `name@` (sub-addressing, RFC 5233).
_SUBADDRESS_HOSTS = frozenset(
    "outlook.com hotmail.com live.com icloud.com me.com proton.me protonmail.com fastmail.com yahoo.com "
    "naver.com kakao.com daum.net".split()
)
# Characters typed or pasted in place of a full stop that Unicode NFKC does not already fold into one: ideographic
# full stop, hyphenation point, middle dot, katakana middle dot, Syriac supralinear and sublinear full stop.
_FULL_STOP_LOOKALIKES = {cp: "." for cp in (0x3002, 0x2027, 0x00B7, 0x30FB, 0x0701, 0x0702)}

# Decoy table. The same JSON text is embedded in the Node.js, Python and Go engines (one generated source), so the
# three cannot drift: `paths` maps a request path to a kind, `kinds` holds the content type and one or more
# bodies for that kind. Every path is one that public scanner wordlists probe and that an application
# has no reason to serve. Placeholders: {T} canary, {B} base64("ci:" + canary), {H} 40 hex characters,
# {N} operator notice (empty unless `decoy_notice` is set).
_DECOY_SPEC = json.loads('{"kinds":{"actuator_env":["application/json; charset=utf-8",["{\\"activeProfiles\\":[\\"prod\\"],\\"propertySources\\":[{\\"name\\":\\"server.ports\\",\\"properties\\":{\\"local.server.port\\":{\\"value\\":8080}}},{\\"name\\":\\"systemEnvironment\\",\\"properties\\":{\\"SPRING_DATASOURCE_URL\\":{\\"value\\":\\"jdbc:postgresql://{W0}:5432/{W2}\\",\\"origin\\":\\"System Environment Property \\\\\\"SPRING_DATASOURCE_URL\\\\\\"\\"},\\"SPRING_DATASOURCE_USERNAME\\":{\\"value\\":\\"{W1}\\",\\"origin\\":\\"System Environment Property \\\\\\"SPRING_DATASOURCE_USERNAME\\\\\\"\\"},\\"SPRING_DATASOURCE_PASSWORD\\":{\\"value\\":\\"{P}\\",\\"origin\\":\\"System Environment Property \\\\\\"SPRING_DATASOURCE_PASSWORD\\\\\\"\\"}}}]}"]],"aws_config":["text/plain; charset=utf-8",["[default]\\nregion = us-east-1\\noutput = json\\n","[default]\\nregion = ap-northeast-2\\noutput = json\\n[profile deploy]\\nregion = ap-northeast-2\\n"]],"aws_credentials":["text/plain; charset=utf-8",["{N}[default]\\naws_access_key_id = {T2}\\naws_secret_access_key = {T}\\n"]],"ci":["text/plain; charset=utf-8",["stages:\\n  - build\\n  - deploy\\n\\nvariables:\\n  DEPLOY_TOKEN: \\"{T}\\"\\n\\nbuild:\\n  stage: build\\n  script:\\n    - npm ci\\n    - npm run build\\n\\ndeploy:\\n  stage: deploy\\n  script:\\n    - ./deploy.sh\\n  only:\\n    - main\\n"]],"docker":["application/json; charset=utf-8",["{\\n\\t\\"auths\\": {\\n\\t\\t\\"registry.internal\\": {\\n\\t\\t\\t\\"auth\\": \\"{B}\\"\\n\\t\\t}\\n\\t}\\n}\\n"]],"env":["text/plain; charset=utf-8",["{N}APP_ENV=production\\nAPP_DEBUG=false\\nDATABASE_URL=postgres://{W1}:{P}@{W0}:5432/{W2}\\nREDIS_URL=redis://cache.internal:6379/0\\nSERVICE_API_KEY={T}\\n","{N}NODE_ENV=production\\nPORT=8080\\nDB_HOST={W0}\\nDB_USER={W1}\\nDB_NAME={W2}\\nDB_PASSWORD={P}\\nJWT_SECRET={T}\\n"]],"git_config":["text/plain; charset=utf-8",["[core]\\n\\trepositoryformatversion = 0\\n\\tfilemode = true\\n\\tbare = false\\n\\tlogallrefupdates = true\\n[remote \\"origin\\"]\\n\\turl = https://{W5}:{G}@{W3}/{W4}.git\\n\\tfetch = +refs/heads/*:refs/remotes/origin/*\\n[branch \\"{W6}\\"]\\n\\tremote = origin\\n\\tmerge = refs/heads/{W6}\\n"]],"git_head":["text/plain; charset=utf-8",["ref: refs/heads/{W6}\\n"]],"git_logs":["text/plain; charset=utf-8",["0000000000000000000000000000000000000000 {H} {W5} <{W5}@{W3}> {TS} +0000\\tclone: from https://{W5}:{G}@{W3}/{W4}.git\\n"]],"htpasswd":["text/plain; charset=utf-8",["admin:{T}\\n"]],"kube":["text/plain; charset=utf-8",["apiVersion: v1\\nkind: Config\\nclusters:\\n- cluster:\\n    server: https://k8s.internal:6443\\n  name: prod\\ncontexts:\\n- context:\\n    cluster: prod\\n    user: deploy\\n  name: prod\\ncurrent-context: prod\\nusers:\\n- name: deploy\\n  user:\\n    token: {T}\\n"]],"npmrc":["text/plain; charset=utf-8",["registry=https://registry.internal/\\n//registry.internal/:_authToken={T}\\nalways-auth=true\\n"]],"php":["text/plain; charset=utf-8",["<?php\\n{N}define( \'DB_NAME\', \'wordpress\' );\\ndefine( \'DB_USER\', \'wp\' );\\ndefine( \'DB_PASSWORD\', \'{T}\' );\\ndefine( \'DB_HOST\', \'wp-db.internal\' );\\ndefine( \'DB_CHARSET\', \'utf8mb4\' );\\ndefine( \'AUTH_KEY\', \'{T2}\' );\\n$table_prefix = \'wp_\';\\ndefine( \'WP_DEBUG\', false );\\nif ( ! defined( \'ABSPATH\' ) ) {\\n\\tdefine( \'ABSPATH\', __DIR__ . \'/\' );\\n}\\nrequire_once ABSPATH . \'wp-settings.php\';\\n"]],"sftp":["application/json; charset=utf-8",["{\\n    \\"name\\": \\"production\\",\\n    \\"host\\": \\"sftp.internal\\",\\n    \\"protocol\\": \\"sftp\\",\\n    \\"port\\": 22,\\n    \\"username\\": \\"deploy\\",\\n    \\"password\\": \\"{T}\\",\\n    \\"remotePath\\": \\"/var/www/app\\",\\n    \\"uploadOnSave\\": false\\n}\\n"]],"sql":["text/plain; charset=utf-8",["--\\n-- PostgreSQL database dump\\n--\\n\\n-- Dumped from database version 15.6\\n-- Dumped by pg_dump version 15.6\\n\\n-- Started on {DT} UTC\\n\\n{N}SET statement_timeout = 0;\\nSET client_encoding = \'UTF8\';\\n\\n--\\n-- Name: {W2}; Type: DATABASE; Schema: -; Owner: {W1}\\n--\\n\\n\\\\connect {W2}\\n\\n--\\n-- Name: api_keys; Type: TABLE; Schema: public; Owner: {W1}\\n--\\n\\nCREATE TABLE public.api_keys (\\n    id integer NOT NULL,\\n    token character varying(64) NOT NULL\\n);\\n\\nALTER TABLE public.api_keys OWNER TO {W1};\\n\\n--\\n-- Data for Name: api_keys; Type: TABLE DATA; Schema: public; Owner: {W1}\\n--\\n\\nCOPY public.api_keys (id, token) FROM stdin;\\n1\\t{T}\\n\\\\.\\n\\n-- Completed on {DT} UTC\\n\\n--\\n-- PostgreSQL database dump complete\\n--\\n"]],"ssh":["text/plain; charset=utf-8",["# moved to the deploy vault\\n# vault token: {T}\\n"]],"svn":["text/plain; charset=utf-8",["12\\n"]]},"paths":{"/.aws/config":"aws_config","/.aws/credentials":"aws_credentials","/.docker/config.json":"docker","/.env":"env","/.env.backup":"env","/.env.bak":"env","/.env.dev":"env","/.env.local":"env","/.env.prod":"env","/.env.production":"env","/.env.save":"env","/.git/config":"git_config","/.git/head":"git_head","/.git/logs/head":"git_logs","/.gitlab-ci.yml":"ci","/.htpasswd":"htpasswd","/.kube/config":"kube","/.npmrc":"npmrc","/.ssh/id_ed25519":"ssh","/.ssh/id_rsa":"ssh","/.svn/entries":"svn","/.travis.yml":"ci","/.vscode/sftp.json":"sftp","/actuator/env":"actuator_env","/backup.sql":"sql","/database.sql":"sql","/db.sql":"sql","/dump.sql":"sql","/id_rsa":"ssh","/sftp-config.json":"sftp","/wp-config.php":"php","/wp-config.php.bak":"php","/wp-config.php.old":"php"},"world":[["db.internal","db01.internal","pg.internal","sql.internal","database.internal","db-primary.internal","rds.internal","dbhost.internal"],["app","appuser","webapp","svc_app","api","backend","service","web"],["app","appdb","app_production","main","production","core","webapp","service"],["git.internal","scm.internal","gitlab.internal","code.internal"],["platform/app","web/site","backend/api","infra/deploy","team/service","core/web"],["ci","deploy","gitlab-ci","builder"],["main","master"]]}')
_CRAWLER_SPEC = json.loads("{\"date\":\"2026-12-14\",\"ops\":[[\"googlebot\",317,\"34.22.85.0/27 34.64.82.64/28 34.65.242.112/28 34.80.50.80/28 34.88.194.0/28 34.89.10.80/28 34.89.198.80/28 34.96.162.48/28 34.100.182.96/28 34.101.50.144/28 34.118.66.0/28 34.118.254.0/28 34.126.178.96/28 34.146.150.144/28 34.147.110.144/28 34.151.74.144/28 34.152.50.64/28 34.154.114.144/28 34.155.98.32/28 34.165.18.176/28 34.175.160.64/28 34.176.130.16/28 35.247.243.240/28 66.249.64.0/23 66.249.66.0/24 66.249.67.0/26 66.249.67.64/27 66.249.68.0/22 66.249.72.0/22 66.249.76.0/23 66.249.78.0/24 66.249.79.0/26 66.249.79.64/27 66.249.79.128/25 192.178.4.0/24 192.178.5.0/27 192.178.6.0/23 2001:4860:4801:2::/64 2001:4860:4801:c::/64 2001:4860:4801:f::/64 2001:4860:4801:10::/60 2001:4860:4801:20::/59 2001:4860:4801:40::/61 2001:4860:4801:48::/62 2001:4860:4801:4c::/63 2001:4860:4801:4e::/64 2001:4860:4801:50::/61 2001:4860:4801:58::/63 2001:4860:4801:60::/59 2001:4860:4801:80::/61 2001:4860:4801:88::/64 2001:4860:4801:90::/61 2001:4860:4801:a0::/61 2001:4860:4801:a8::/62 2001:4860:4801:ac::/63 2001:4860:4801:ae::/64 2001:4860:4801:b0::/62 2001:4860:4801:b4::/63 2001:4860:4801:b6::/64\"],[\"google-special\",272,\"66.249.87.0/24 66.249.89.0/24 66.249.90.0/23 66.249.92.0/24 72.14.199.0/24 74.125.148.0/23 74.125.150.0/25 74.125.150.128/26 74.125.150.192/27 74.125.151.0/24 74.125.216.0/22 108.177.2.0/24 192.178.16.0/24 192.178.17.0/27 209.85.238.0/24 2001:4860:4801:2008::/64 2001:4860:4801:200c::/63 2001:4860:4801:2010::/60 2001:4860:4801:2020::/59 2001:4860:4801:2040::/61 2001:4860:4801:2048::/62 2001:4860:4801:204c::/63 2001:4860:4801:204e::/64 2001:4860:4801:2050::/62 2001:4860:4801:2054::/63 2001:4860:4801:2056::/64 2001:4860:4801:2060::/59 2001:4860:4801:2080::/61 2001:4860:4801:2088::/64 2001:4860:4801:2090::/61 2001:4860:4801:20a0::/62 2001:4860:4801:20a4::/63 2001:4860:4801:20a6::/64 2001:4860:4801:20b0::/62 2001:4860:4801:20b4::/63 2001:4860:4801:20b6::/64\"],[\"google-fetchers\",504,\"64.233.172.0/23 66.102.6.0/23 66.102.8.0/23 66.249.80.0/22 66.249.84.0/24 66.249.85.0/25 66.249.85.128/26 66.249.88.0/24 66.249.93.0/24 74.125.208.0/24 74.125.209.0/25 74.125.209.128/26 74.125.209.192/27 74.125.210.0/24 74.125.211.0/25 74.125.212.0/24 74.125.213.0/25 74.125.214.0/23 142.250.32.0/24 142.250.33.0/25 142.250.33.128/27 172.253.180.0/26 172.253.180.64/27 172.253.181.0/24 172.253.182.0/25 172.253.182.128/27 172.253.183.0/24 192.178.8.0/25 192.178.8.128/27 192.178.9.0/24 192.178.10.0/25 192.178.10.128/27 192.178.11.0/24 192.178.12.0/25 192.178.12.128/26 192.178.12.192/27 192.178.13.0/24 192.178.14.0/27 192.178.15.0/24 2001:4860:4801:4004::/64 2001:4860:4801:4008::/63 2001:4860:4801:400f::/64 2001:4860:4801:4010::/64 2001:4860:4801:4015::/64 2001:4860:4801:4016::/63 2001:4860:4801:4018::/64 2001:4860:4801:401a::/63 2001:4860:4801:401c::/64 2001:4860:4801:4020::/61 2001:4860:4801:4028::/62 2001:4860:4801:4030::/60 2001:4860:4801:4040::/59 2001:4860:4801:4060::/61 2001:4860:4801:4068::/62 2001:4860:4801:406c::/63 2001:4860:4801:406e::/64 2001:4860:4801:4070::/60 2001:4860:4801:4080::/61 2001:4860:4801:4088::/62 2001:4860:4801:4090::/62 2001:4860:4801:4094::/63 2001:4860:4801:4096::/64 2001:4860:4801:40a0::/62 2001:4860:4801:40a4::/64 2001:4860:4801:40b0::/61 2001:4860:4801:40b8::/63 2001:4860:4801:40ba::/64 2001:4860:4801:40c0::/62 2001:4860:4801:40c4::/63 2001:4860:4801:40c6::/64 2001:4860:4801:40d0::/60 2001:4860:4801:40e0::/62 2001:4860:4801:40f0::/60 2001:4860:4801:4100::/61 2001:4860:4801:4110::/62 2001:4860:4801:4114::/64 2001:4860:4801:4120::/60 2001:4860:4801:4130::/62 2001:4860:4801:4134::/63 2001:4860:4801:4136::/64 2001:4860:4801:4140::/61 2001:4860:4801:4150::/61 2001:4860:4801:4158::/62 2001:4860:4801:415c::/63 2001:4860:4801:415e::/64 2001:4860:4801:4160::/61 2001:4860:4801:4168::/62\"],[\"google-agents\",20,\"74.125.232.0/25 136.121.16.0/24 136.121.24.0/21 136.121.40.0/21 136.122.0.0/16 2001:4860:c::/121\"],[\"bingbot\",29,\"13.66.139.0/24 13.66.144.0/24 13.67.10.16/28 13.69.66.240/28 13.71.172.224/28 20.15.133.160/27 20.36.108.32/28 20.43.120.16/28 20.74.197.0/28 20.79.107.240/28 20.125.163.80/28 40.77.139.0/25 40.77.167.0/24 40.77.177.0/24 40.77.178.0/23 40.77.188.0/22 40.77.202.0/24 40.79.131.208/28 40.79.186.176/28 51.105.67.0/28 52.130.224.112/28 52.167.144.0/24 52.231.148.0/28 65.55.210.0/24 139.217.52.0/28 157.55.39.0/24 191.233.204.224/28 199.30.24.0/23 207.46.13.0/24\"],[\"applebot\",24,\"17.166.20.0/22 17.166.24.0/23 17.166.150.0/23 17.166.152.0/22 17.166.192.48/28 17.166.232.0/22 17.166.236.0/23 17.166.240.48/28 17.166.248.48/28 17.241.193.160/27 17.241.200.160/27 17.241.208.160/27\"],[\"gptbot\",18,\"4.227.36.0/25 20.125.66.80/28 20.171.206.0/23 52.230.152.0/24 74.7.175.128/25 74.7.227.0/24 74.7.228.0/25 74.7.230.0/25 74.7.241.0/24 74.7.242.0/25 74.7.243.128/25 74.7.244.0/25 132.196.86.0/24 172.182.202.0/25 172.182.207.0/25\"],[\"oai-searchbot\",39,\"4.227.36.0/25 13.66.216.176/28 20.14.99.96/28 20.25.151.224/28 20.42.10.176/28 20.168.18.32/28 20.169.6.224/28 20.169.7.48/28 20.169.77.0/25 20.171.53.224/28 20.171.123.64/28 23.102.145.48/28 40.67.175.0/25 40.90.214.16/28 51.8.102.0/24 74.7.175.128/25 74.7.228.0/23 74.7.230.0/25 74.7.241.128/25 74.7.242.128/25 74.7.243.0/25 74.7.244.0/25 104.210.140.128/28 135.234.64.0/24 172.182.193.80/28 172.182.193.224/28 172.182.194.32/28 172.182.194.144/28 172.182.195.48/28 172.182.209.208/28 172.182.211.192/28 172.182.213.192/28 172.182.224.0/28 172.203.190.80/28 172.203.190.112/28 172.203.190.128/28\"],[\"chatgpt-user\",364,\"4.151.71.176/28 4.151.119.48/28 4.184.61.192/28 4.189.118.208/28 4.189.119.48/28 4.193.45.192/28 4.197.22.112/28 4.197.64.0/27 4.197.64.48/28 4.197.64.64/28 4.197.115.112/28 4.201.52.48/28 4.201.58.144/28 4.201.67.32/28 4.201.102.32/27 4.201.102.96/28 4.201.232.64/28 4.205.27.128/28 4.205.128.176/28 4.218.24.64/28 4.226.200.16/28 4.226.226.32/28 4.228.101.112/28 4.232.94.208/28 9.129.0.0/16 9.160.34.144/28 9.160.36.16/28 9.160.96.16/28 9.160.107.48/28 9.160.107.112/28 9.160.128.16/28 9.160.128.64/28 9.160.163.128/28 9.163.101.48/28 9.205.8.48/28 9.205.8.64/28 9.205.25.128/28 9.205.30.128/27 9.205.30.176/28 9.205.93.224/27 9.205.94.0/28 9.205.94.144/28 9.205.128.32/27 9.223.181.208/28 9.234.96.192/28 9.234.97.96/28 13.65.138.112/28 13.67.72.16/28 13.71.2.208/28 13.76.32.208/28 13.76.116.80/28 13.78.76.112/28 13.83.167.128/28 13.83.237.176/28 20.15.237.208/28 20.17.108.192/28 20.24.18.144/28 20.24.189.176/28 20.41.226.160/28 20.45.178.144/28 20.52.118.0/28 20.55.229.144/28 20.56.38.160/28 20.57.199.192/28 20.59.229.32/28 20.63.180.96/28 20.63.221.64/28 20.65.156.80/28 20.65.170.144/28 20.68.151.224/28 20.70.48.32/28 20.78.100.240/28 20.78.130.48/28 20.78.132.48/28 20.78.197.96/28 20.80.77.144/28 20.83.39.160/28 20.83.243.176/28 20.89.220.64/28 20.98.18.80/28 20.102.212.144/28 20.113.211.112/28 20.113.225.112/28 20.118.254.192/26 20.125.112.224/28 20.125.144.144/28 20.161.75.208/28 20.165.109.32/28 20.168.7.192/28 20.169.73.32/28 20.169.73.64/28 20.169.78.48/28 20.169.78.64/28 20.169.78.128/28 20.169.78.160/28 20.169.78.192/28 20.169.86.224/27 20.169.118.16/28 20.170.184.16/28 20.170.184.32/27 20.170.184.64/27 20.172.29.32/28 20.189.206.112/28 20.192.5.176/28 20.194.1.0/28 20.195.206.224/28 20.196.92.176/28 20.196.213.160/28 20.197.251.144/28 20.199.211.160/28 20.199.242.0/28 20.199.243.192/28 20.200.212.240/28 20.203.190.208/28 20.204.112.64/28 20.206.101.192/28 20.206.103.80/28 20.208.196.80/28 20.210.211.192/28 20.212.62.208/28 20.215.187.208/28 20.215.219.128/28 20.215.219.160/28 20.215.219.208/28 20.218.30.240/28 20.218.31.128/28 20.218.47.192/26 20.219.29.208/28 20.219.30.112/28 20.219.71.192/28 20.219.161.192/28 20.219.184.96/28 20.221.78.80/28 20.222.28.96/28 20.222.36.192/28 20.222.59.224/28 20.226.108.176/28 20.227.140.32/28 20.228.106.176/28 20.235.87.224/28 20.235.167.48/28 20.249.63.208/28 20.250.6.128/28 20.250.136.64/28 20.254.201.208/28 23.98.142.176/28 23.98.186.64/28 23.98.186.96/28 23.98.186.176/28 23.98.186.192/28 23.101.217.176/28 23.102.140.144/28 23.102.141.32/28 40.67.164.144/28 40.74.200.208/28 40.74.202.80/28 40.81.67.96/28 40.81.234.144/28 40.84.221.208/28 40.84.221.224/28 40.116.73.208/28 40.119.36.240/28 40.124.155.160/28 40.124.161.0/28 40.124.164.32/28 40.124.218.208/28 40.124.218.224/28 40.124.227.208/28 40.124.234.176/28 40.124.249.160/27 48.210.238.0/28 48.215.128.176/28 48.215.128.192/28 48.221.40.176/28 48.221.184.80/28 48.221.184.96/28 51.8.155.48/28 51.8.155.112/28 51.57.0.96/28 51.57.158.96/27 51.57.158.128/27 51.57.163.16/28 51.57.163.32/28 51.59.24.64/27 51.59.48.80/28 51.107.73.176/28 51.116.2.80/28 51.116.221.96/28 51.142.84.16/28 52.141.1.0/28 52.141.1.208/28 52.141.20.16/28 52.147.52.144/28 52.148.4.16/28 52.148.129.32/28 52.156.77.144/28 52.159.227.32/28 52.159.249.96/28 52.161.49.96/28 52.165.212.48/28 52.172.129.160/28 52.173.219.96/27 52.173.221.16/28 52.173.221.176/28 52.173.221.208/28 52.173.234.16/28 52.173.234.80/28 52.173.235.0/28 52.176.139.64/28 52.183.217.240/28 52.190.137.16/28 52.190.137.144/28 52.190.139.48/28 52.190.142.64/28 52.190.190.16/28 52.190.251.112/28 52.225.75.208/28 52.231.30.48/28 52.231.34.176/28 52.231.39.144/28 52.231.50.64/28 52.236.94.144/28 52.241.146.208/28 52.242.132.224/27 52.248.46.224/28 52.253.140.64/28 52.255.109.80/28 52.255.109.96/28 52.255.109.144/28 52.255.111.0/28 52.255.111.80/28 57.153.213.64/28 57.154.174.112/28 57.154.175.0/28 57.154.187.32/28 68.154.28.96/28 68.220.57.64/28 68.221.77.176/28 68.221.180.96/28 70.153.32.16/28 70.153.32.32/28 70.153.87.224/28 70.153.189.192/28 70.156.152.96/28 74.7.35.48/28 74.7.35.112/28 74.7.36.64/27 74.7.36.96/28 74.7.36.128/27 74.7.36.224/28 74.7.104.240/28 74.7.108.96/28 74.152.51.224/28 74.152.65.144/28 74.152.67.176/28 74.159.8.16/28 74.159.51.96/28 74.159.127.128/28 74.161.200.96/28 74.224.217.64/28 74.226.253.160/28 74.248.37.160/28 85.211.128.16/28 85.211.128.32/28 104.44.128.240/28 104.208.184.192/28 104.210.139.192/28 104.210.139.224/28 104.210.140.16/28 128.85.198.32/28 132.196.82.48/28 134.33.102.192/28 134.138.52.16/28 134.138.52.64/28 134.138.52.96/28 134.138.52.128/28 134.138.57.64/27 134.138.57.176/28 134.138.58.32/28 134.149.233.80/28 135.13.64.240/28 135.116.84.112/28 135.116.136.160/28 135.119.98.112/28 135.220.73.208/28 135.220.73.240/28 135.233.181.16/28 135.237.131.208/28 135.237.133.48/28 137.135.191.176/28 138.91.46.96/28 145.132.136.96/28 158.158.5.32/28 158.158.7.32/28 158.158.103.32/28 168.63.252.240/28 172.132.67.96/28 172.134.248.0/27 172.162.248.64/28 172.170.1.80/28 172.170.225.0/28 172.170.241.80/28 172.172.206.48/28 172.175.152.224/28 172.178.140.144/28 172.178.141.112/28 172.178.141.128/28 172.183.143.224/28 172.183.222.128/28 172.192.112.208/28 172.197.160.192/28 172.197.163.32/28 172.197.202.176/28 172.197.203.16/28 172.198.52.224/27 172.198.58.176/28 172.198.78.192/28 172.198.79.112/28 172.198.161.128/28 172.199.137.80/28 172.202.52.96/28 172.204.18.48/28 172.204.28.224/28 172.204.29.176/28 172.204.29.192/28 172.204.96.80/28 172.205.189.192/28 172.206.38.240/28 172.207.1.32/28 172.212.172.160/28 172.212.231.96/27 172.215.215.32/28 191.232.238.96/28 191.233.197.0/28 191.233.199.160/28 191.234.167.144/28 191.235.99.160/28 191.237.249.64/28\"],[\"oai-adsbot\",2,\"20.168.90.128/25 130.131.229.128/25\"],[\"anthropic\",15,\"34.152.124.140/32 34.153.21.190/32 34.162.27.34/32 34.162.86.102/32 34.162.90.102/32 34.162.111.78/32 34.162.153.71/32 34.162.191.81/32 34.162.230.222/32 34.162.244.71/32 34.186.252.4/32 136.79.143.251/32 136.83.20.215/32 153.61.208.192/27 216.73.216.0/22\"],[\"perplexitybot\",21,\"3.41.218.160/29 3.222.232.239/32 3.224.62.45/32 18.97.1.228/32 18.97.9.96/29 18.210.92.235/32 107.20.236.150/32\"],[\"perplexity-user\",10,\"18.97.43.80/29 34.193.163.52/32 44.208.221.197/32\"],[\"duckduckbot\",486,\"4.144.148.23/32 4.144.182.50/32 4.144.227.142/32 4.144.251.39/32 4.149.142.7/32 4.149.159.71/32 4.149.159.102/32 4.149.216.220/32 4.150.142.218/32 4.154.193.167/32 4.156.30.123/32 4.156.136.79/32 4.156.154.107/32 4.157.77.76/32 4.172.49.103/32 4.177.16.196/32 4.182.10.198/32 4.182.131.108/32 4.195.133.120/32 4.201.125.59/32 4.201.141.71/32 4.201.197.203/32 4.201.206.133/32 4.201.220.8/32 4.207.220.92/32 4.209.224.56/32 4.213.46.14/32 4.226.40.135/32 4.228.76.163/32 4.237.155.54/32 4.237.244.80/32 4.242.119.13/32 4.246.10.252/32 4.248.234.26/32 4.249.216.104/32 4.249.223.51/32 4.249.238.11/32 4.254.123.56/32 4.255.35.121/32 4.255.39.80/32 13.86.35.212/32 13.89.106.77/32 13.90.178.139/32 20.3.1.178/32 20.3.60.212/32 20.8.252.26/32 20.9.114.242/32 20.12.141.99/32 20.12.249.123/32 20.12.252.21/32 20.13.44.19/32 20.15.142.178/32 20.23.88.231/32 20.29.149.44/32 20.29.154.56/32 20.40.133.240/32 20.40.147.172/32 20.43.150.85/32 20.43.150.93/32 20.43.152.28/32 20.43.172.120/32 20.44.222.1/32 20.49.129.236/32 20.49.136.28/32 20.50.48.159/32 20.50.48.192/32 20.50.49.0/32 20.50.49.25/32 20.50.49.40/32 20.50.49.55/32 20.50.49.237/32 20.50.50.46/32 20.50.50.118/32 20.50.50.121/32 20.50.50.123/32 20.50.50.130/32 20.50.50.134/32 20.50.50.145/32 20.50.50.146/32 20.50.50.163/32 20.50.168.91/32 20.53.78.106/32 20.53.78.123/32 20.53.78.138/32 20.53.78.144/32 20.53.78.236/32 20.53.91.2/32 20.53.92.211/32 20.53.134.160/32 20.54.224.39/32 20.56.197.58/32 20.56.197.63/32 20.59.0.65/32 20.61.34.40/32 20.61.142.192/32 20.62.224.44/32 20.64.185.45/32 20.69.74.250/32 20.69.129.205/32 20.69.131.45/32 20.69.138.149/32 20.69.138.189/32 20.69.144.137/32 20.69.146.171/32 20.69.147.21/32 20.69.171.204/32 20.71.12.143/32 20.71.69.210/32 20.72.197.110/32 20.72.203.250/32 20.72.218.29/32 20.72.221.33/32 20.72.221.45/32 20.72.225.13/32 20.72.242.93/32 20.72.242.209/32 20.73.132.240/32 20.73.202.147/32 20.75.144.152/32 20.75.254.61/32 20.77.146.108/32 20.79.226.26/32 20.79.238.198/32 20.79.239.66/32 20.80.114.203/32 20.80.120.41/32 20.80.129.80/32 20.80.135.7/32 20.80.156.88/32 20.81.115.13/32 20.82.24.207/32 20.84.138.61/32 20.84.219.45/32 20.84.251.223/32 20.85.138.75/32 20.85.167.56/32 20.85.187.146/32 20.88.168.65/32 20.93.28.24/32 20.93.49.96/32 20.99.154.113/32 20.99.255.235/32 20.100.136.36/32 20.100.140.155/32 20.101.17.173/32 20.102.34.205/32 20.109.129.162/32 20.109.130.190/32 20.109.241.18/32 20.112.58.44/32 20.113.3.121/32 20.113.14.159/32 20.115.181.187/32 20.118.11.251/32 20.119.127.146/32 20.121.75.32/32 20.166.171.150/32 20.170.75.54/32 20.175.232.228/32 20.185.79.15/32 20.185.79.47/32 20.190.21.172/32 20.191.44.16/32 20.191.44.22/32 20.191.44.119/32 20.191.44.234/32 20.191.45.212/32 20.193.12.126/32 20.193.24.10/32 20.193.24.251/32 20.193.25.197/32 20.193.27.215/32 20.193.45.113/32 20.195.58.189/32 20.195.108.47/32 20.197.209.11/32 20.197.209.27/32 20.198.132.126/32 20.198.152.208/32 20.201.15.208/32 20.204.228.200/32 20.204.240.172/32 20.204.241.148/32 20.204.242.19/32 20.204.242.101/32 20.204.243.55/32 20.204.246.81/32 20.204.246.254/32 20.207.72.11/32 20.207.72.21/32 20.207.72.110/32 20.207.72.113/32 20.207.97.190/32 20.207.99.197/32 20.207.107.181/32 20.207.117.66/32 20.212.90.107/32 20.212.139.34/32 20.216.200.223/32 20.219.43.246/32 20.219.45.67/32 20.219.45.190/32 20.221.10.115/32 20.221.84.185/32 20.226.133.105/32 20.231.254.179/32 20.232.51.46/32 20.232.249.95/32 20.236.40.93/32 20.236.195.196/32 20.236.198.192/32 20.236.227.113/32 20.236.233.23/32 20.236.247.180/32 20.237.1.51/32 20.241.135.19/32 20.241.147.151/32 20.241.153.203/32 20.241.164.5/32 20.241.241.100/32 20.242.133.53/32 20.242.135.165/32 20.242.211.139/32 20.242.215.53/32 20.242.237.240/32 20.246.132.168/32 20.246.225.34/32 20.247.235.11/32 20.250.51.113/32 20.252.9.6/32 20.252.16.193/32 20.252.41.18/32 20.252.63.162/32 20.252.88.10/32 20.253.59.76/32 20.253.96.199/32 20.253.114.51/32 40.64.67.220/32 40.64.78.45/32 40.64.88.145/32 40.64.105.247/32 40.64.106.11/32 40.64.106.152/32 40.65.78.86/32 40.76.162.17/32 40.76.162.191/32 40.76.162.208/32 40.76.162.247/32 40.76.163.7/32 40.76.163.23/32 40.76.173.151/32 40.81.250.205/32 40.82.218.203/32 40.88.21.235/32 40.88.195.62/32 40.89.243.175/32 40.114.182.45/32 40.114.182.153/32 40.114.182.172/32 40.114.183.88/32 40.114.183.196/32 40.114.183.251/32 40.119.232.50/32 40.119.232.146/32 40.119.232.215/32 40.119.232.218/32 40.119.232.251/32 40.121.121.54/32 40.127.154.196/32 48.192.16.86/32 48.192.74.178/32 48.200.33.227/32 48.202.155.200/32 48.202.171.124/32 48.204.32.87/32 48.206.18.152/32 48.217.23.236/32 48.217.129.210/32 48.217.212.89/32 48.223.209.110/32 51.8.31.28/32 51.8.71.117/32 51.8.253.152/32 51.104.144.31/32 51.104.146.225/32 51.104.146.235/32 51.104.160.167/32 51.104.160.177/32 51.104.161.32/32 51.104.162.149/32 51.104.163.250/32 51.104.164.109/32 51.104.164.147/32 51.104.164.189/32 51.104.164.215/32 51.104.166.111/32 51.104.167.19/32 51.104.167.52/32 51.104.167.54/32 51.104.167.61/32 51.104.167.71/32 51.104.167.87/32 51.104.167.88/32 51.104.167.95/32 51.104.167.96/32 51.104.167.104/32 51.104.167.110/32 51.104.180.26/32 51.104.180.47/32 51.104.180.53/32 51.107.40.209/32 51.116.131.221/32 51.120.48.122/32 51.138.90.161/32 51.138.90.206/32 51.138.90.233/32 51.143.114.45/32 51.145.185.16/32 52.142.24.149/32 52.142.26.175/32 52.143.95.162/32 52.143.95.204/32 52.143.241.111/32 52.143.242.6/32 52.143.243.117/32 52.143.244.81/32 52.143.247.235/32 52.146.57.51/32 52.146.58.236/32 52.146.59.12/32 52.146.59.154/32 52.146.59.156/32 52.146.63.80/32 52.148.161.87/32 52.148.165.38/32 52.149.25.43/32 52.149.28.18/32 52.149.28.83/32 52.149.30.45/32 52.149.56.151/32 52.149.58.27/32 52.149.58.69/32 52.149.58.139/32 52.149.58.173/32 52.149.60.38/32 52.149.61.51/32 52.154.60.82/32 52.154.169.50/32 52.154.169.200/32 52.154.170.26/32 52.154.170.28/32 52.154.170.88/32 52.154.170.96/32 52.154.170.113/32 52.154.170.117/32 52.154.170.122/32 52.154.170.209/32 52.154.170.229/32 52.154.170.243/32 52.154.171.0/32 52.154.171.44/32 52.154.171.70/32 52.154.171.87/32 52.154.171.150/32 52.154.171.196/32 52.154.171.205/32 52.154.171.235/32 52.154.171.250/32 52.154.172.2/32 52.154.204.93/32 52.185.93.208/32 52.186.37.211/32 52.188.89.106/32 52.189.70.103/32 52.190.37.160/32 52.191.82.242/32 52.191.222.158/32 52.224.16.221/32 52.224.16.229/32 52.224.19.152/32 52.224.20.174/32 52.224.20.181/32 52.224.20.186/32 52.224.20.190/32 52.224.20.193/32 52.224.20.203/32 52.224.20.204/32 52.224.20.223/32 52.224.20.227/32 52.224.20.249/32 52.224.21.4/32 52.224.21.19/32 52.224.21.20/32 52.224.21.23/32 52.224.21.27/32 52.224.21.49/32 52.224.21.51/32 52.224.21.53/32 52.224.21.55/32 52.224.21.61/32 52.224.147.21/32 52.224.191.245/32 52.242.224.168/32 52.250.46.221/32 57.151.44.140/32 57.152.17.237/32 57.152.62.107/32 57.152.72.128/32 57.155.18.44/32 57.165.205.172/32 57.167.88.38/32 64.236.15.33/32 64.236.93.100/32 64.236.118.43/32 68.219.152.220/32 72.144.95.185/32 74.163.169.106/32 74.163.208.206/32 74.179.200.126/32 74.179.232.116/32 74.242.194.48/32 98.70.219.37/32 104.43.54.127/32 104.43.55.116/31 104.43.55.166/31 108.141.83.74/32 128.203.82.154/32 128.203.132.152/32 128.203.181.79/32 128.203.214.241/32 128.203.236.110/32 130.107.228.224/32 131.145.39.118/32 131.189.183.241/32 132.164.209.198/32 132.196.106.146/32 132.220.1.71/32 134.33.207.189/32 135.171.251.169/32 135.233.63.237/32 135.234.221.112/32 135.235.183.95/32 172.168.12.93/32 172.168.43.43/32 172.168.51.216/32 172.168.53.53/32 172.168.81.217/32 172.168.94.160/32 172.168.115.250/32 172.168.133.76/32 172.168.137.102/32 172.168.152.88/32 172.168.173.230/32 172.168.190.186/32 172.168.227.120/32 172.168.254.119/32 172.169.7.33/32 172.169.17.165/32 172.169.28.184/32 172.169.36.43/32 172.169.53.208/32 172.169.60.134/32 172.169.93.148/32 172.169.164.109/32 172.169.177.131/32 172.169.181.237/32 172.171.37.221/32 172.179.105.87/32 172.179.128.118/32 172.188.250.220/32 172.189.40.18/32 172.193.184.42/32 172.193.197.146/32 172.193.245.229/32 172.194.141.49/32 172.199.55.212/32 172.210.111.68/32 191.233.3.197/32 191.233.3.202/32 191.234.216.4/32 191.234.216.178/32 191.235.201.214/32 191.235.202.38/32 191.235.202.48/32\"],[\"meta\",27,\"31.13.24.0/21 31.13.64.0/18 45.64.40.0/22 57.141.0.0/19 57.141.32.0/22 57.144.0.0/14 66.220.144.0/20 69.63.176.0/20 69.171.224.0/19 74.119.76.0/22 103.4.96.0/22 129.134.0.0/16 147.75.208.0/20 157.240.0.0/16 163.70.128.0/17 163.77.128.0/17 173.252.64.0/18 179.60.192.0/22 185.60.216.0/22 185.89.216.0/22 204.15.20.0/22 2401:db00::/32 2620:0:1c00::/40 2a03:2880::/31 2a03:2887:ff2c::/47 2a03:83e1::/32 2a03:83e2::/31\"],[\"telegram\",14,\"91.105.192.0/23 91.108.4.0/22 91.108.8.0/21 91.108.16.0/21 91.108.56.0/22 149.154.160.0/20 185.76.151.0/24 2001:67c:4e8::/48 2001:b28:f23c::/47 2001:b28:f23f::/48 2a0a:f280::/32\"],[\"discord\",20,\"34.73.62.161/32 34.74.100.84/32 34.74.113.139/32 34.75.19.245/32 34.138.20.118/32 34.138.218.50/32 34.139.115.226/32 34.148.171.212/32 35.190.130.193/32 35.196.132.85/32 35.227.34.53/32 35.227.62.178/32 35.231.24.24/32 35.231.179.220/32 35.237.4.214/32 35.237.58.227/32 35.237.169.55/32 35.243.226.206/32 104.196.23.152/32 104.196.222.45/32\"]],\"src\":{\"googlebot\":\"https://developers.google.com/static/crawling/ipranges/common-crawlers.json\",\"google-special\":\"https://developers.google.com/static/crawling/ipranges/special-crawlers.json\",\"google-fetchers\":\"https://developers.google.com/static/crawling/ipranges/user-triggered-fetchers-google.json\",\"google-agents\":\"https://developers.google.com/static/crawling/ipranges/user-triggered-agents.json\",\"bingbot\":\"https://www.bing.com/toolbox/bingbot.json\",\"applebot\":\"https://search.developer.apple.com/applebot.json\",\"gptbot\":\"https://openai.com/gptbot.json\",\"oai-searchbot\":\"https://openai.com/searchbot.json\",\"chatgpt-user\":\"https://openai.com/chatgpt-user.json\",\"oai-adsbot\":\"https://openai.com/adsbot.json\",\"anthropic\":\"https://claude.com/crawling/bots.json\",\"perplexitybot\":\"https://www.perplexity.ai/perplexitybot.json\",\"perplexity-user\":\"https://www.perplexity.ai/perplexity-user.json\",\"duckduckbot\":\"https://duckduckgo.com/duckduckbot.json\",\"telegram\":\"https://core.telegram.org/resources/cidr.txt\",\"discord\":\"https://cdn.discordapp.com/ipranges/discord.json\"},\"dns\":[[\"googlebot.com\",\"googlebot\",\"\"],[\"google.com\",\"google-fetchers\",\"google-proxy-\"],[\"google.com\",\"google-special\",\"rate-limited-proxy-\"],[\"search.msn.com\",\"bingbot\",\"\"],[\"applebot.apple.com\",\"applebot\",\"\"],[\"web.naver.com\",\"naver\",\"\"],[\"yandex.ru\",\"yandex\",\"\"],[\"yandex.net\",\"yandex\",\"\"],[\"yandex.com\",\"yandex\",\"\"]],\"rented\":[\"amazonaws.com\",\"amazonaws.com.cn\",\"compute.internal\",\"ec2.internal\",\"googleusercontent.com\",\"1e100.net\",\"azure.com\",\"cloudapp.net\",\"linode.com\",\"linodeusercontent.com\",\"vultr.com\",\"vultrusercontent.com\",\"choopa.net\",\"digitalocean.com\",\"digitaloceanspaces.com\",\"ondigitalocean.app\",\"ovh.net\",\"ovh.com\",\"your-server.de\",\"oraclecloud.com\",\"oraclevcn.com\",\"hwclouds-dns.com\",\"myhuaweicloud.com\",\"aliyuncs.com\",\"contaboserver.net\",\"contabo.net\",\"scw.cloud\",\"online.net\",\"poneytelecom.eu\",\"softlayer.com\",\"secureserver.net\",\"hostwindsdns.com\",\"colocrossing.com\",\"kimsufi.com\",\"ovh.ca\",\"leaseweb.com\",\"leaseweb.net\",\"scaleway.com\",\"onlinehome-server.com\",\"onlinehome-server.info\",\"hetzner.com\",\"hetzner.de\",\"hetzner.cloud\",\"comcast.net\",\"rr.com\",\"verizon.net\",\"sbcglobal.net\",\"cox.net\",\"charter.com\",\"t-ipconnect.de\",\"t-dialin.net\",\"kornet.net\",\"bbtec.net\",\"hinet.net\",\"btcentralplus.com\",\"virginm.net\",\"proxad.net\",\"wanadoo.fr\",\"uk.com\",\"us.com\",\"eu.com\",\"de.com\",\"gb.net\",\"uk.net\",\"se.net\",\"br.com\",\"cn.com\",\"jpn.com\",\"sa.com\",\"za.com\",\"ru.com\",\"co.com\",\"eu.org\",\"cloudfront.net\",\"akamaitechnologies.com\",\"akamaiedge.net\",\"fastly.net\",\"cloudflare.com\",\"cloudflare.net\",\"azureedge.net\",\"duckdns.org\",\"no-ip.com\",\"no-ip.org\",\"no-ip.biz\",\"no-ip.info\",\"noip.com\",\"ddns.net\",\"dyndns.org\",\"dyndns.com\",\"dyn.com\",\"dynu.com\",\"dynu.net\",\"hopto.org\",\"zapto.org\",\"sytes.net\",\"myftp.org\",\"servehttp.com\",\"afraid.org\",\"mooo.com\",\"changeip.com\",\"ddnss.de\",\"nip.io\",\"sslip.io\",\"xip.io\",\"traefik.me\",\"ngrok.io\",\"ngrok.app\",\"ngrok-free.app\",\"trycloudflare.com\",\"loca.lt\",\"serveo.net\",\"dynv6.net\",\"freeddns.org\"],\"sld\":[\"ac\",\"co\",\"com\",\"edu\",\"gov\",\"mil\",\"net\",\"org\"],\"sldcc\":{\"ad\":\"jp vn\",\"biz\":\"az bb cy et fj gh id in ki ls mv mw my ni nr pk pl pr ss tj tr tt ua vn zm\",\"ed\":\"ao ci cr jp\",\"es\":\"kr\",\"go\":\"ci cr id it jp ke kr th tj tz ug\",\"gob\":\"ar bo cl cu do ec es gt hn mx ni pa pe pk sv ve\",\"gouv\":\"ci fr ht km ml sn\",\"gr\":\"it jp\",\"hs\":\"kr\",\"info\":\"az bb bd bj bo ec eg et fj gu ht hu in ke ki la ls ml mv nf ni nr pl pr ro sd tn tr tt tz ve vn zm\",\"int\":\"ar az bo ci cv in la lk mv mw ni pt tj ve vn\",\"kg\":\"kr\",\"lg\":\"jp ua\",\"ltd\":\"cy gi lk uk\",\"me\":\"bw eg in it ke kr so ss tz uk us\",\"ms\":\"it kr us\",\"ne\":\"jp ke kr tz ug us\",\"nhs\":\"uk\",\"nom\":\"ag co es fr io km mg nc ni pa pe pl ro tm ve za\",\"or\":\"at bi ci cr id it jp ke kr mu th tz ug us\",\"pe\":\"ca it kr\",\"plc\":\"ly uk\",\"police\":\"uk\",\"pp\":\"az se ua\",\"re\":\"it kr no\",\"sc\":\"cn ke kr ls tz ug us\",\"sch\":\"ae bd id ir jo lk ly ng qa sa ss uk zm\"}}")
_EDGE_DECOYS = _DECOY_SPEC["paths"]
# Paths nobody who uses an application asks for, besides the exact ones in the table above: a copy of a secret file under
# another name or in another folder, a path that climbs out of the web root, a system file, the cloud metadata address.
# A request a browser assembled is left to the application (an image link on any page can make a browser ask), and so are the
# pages of a file browser or a code host, which show such files on purpose, and a published template (.env.example).
_NEVER_SHOWN_RX = re.compile(r"\A/_next/data/[^/]+/(?:[^/.][^/]*/)*[^/.][^/]*\.json\Z|\A/(?:[^/]+/){0,3}(?:api/contents|files|edit|tree|lab|view|notebooks|raw|download|dav|webdav|vscode-remote-resource)/|\A/[^/]+/[^/]+/(?:-/)?(?:raw|blob|src|browse|edit|tree|commits?)/|/-/(?:raw|blob|blame|edit|tree|commits?)/|/repos/[^/]+/[^/]+/(?:raw|media|contents|archive)/|/(?:contents|repository/files)/|/v[0-9]+/objects?/|/\.env\.(?:example|sample|dist|template)\Z|/\.env[a-z0-9_.-]*\.(?:[cm]?[jt]s|html?|md)\Z")
_NEVER_FILES = (
    ("env", re.compile(r"/\.env(?:[._-][a-z0-9_.-]*)?~?\Z")),
    ("git_config", re.compile(r"/\.git/?\Z|/\.git/(?:config|index|logs|commit_editmsg|orig_head|description|hooks)(?:/|\Z)|\A/\.git/(?:head|objects|packed-refs|fetch_head|refs)(?:/|\Z)")),
    ("ssh", re.compile(r"/\.ssh/|/id_(?:rsa|dsa|ecdsa|ed25519)\Z")),
    ("aws_credentials", re.compile(r"/\.aws/")),
    ("kube", re.compile(r"/\.kube/")),
    ("docker", re.compile(r"/\.docker/")),
    ("svn", re.compile(r"/\.(?:svn|hg)/")),
    ("npmrc", re.compile(r"/\.npmrc\Z")),
    ("htpasswd", re.compile(r"/\.htpasswd\Z")),
    ("php", re.compile(r"/wp-config\.php(?:[._-](?:bak|backup|old|orig|save|swp|txt|new|tmp|copy|dist|[0-9]+))?~?\Z")),
    ("sql", re.compile(r"\A/(?:(?:backups?|sql|db|database|dumps?|old|tmp|www|public|admin|data|\.\.)/)?(?:backup|database|db|dump)\.sql(?:\.(?:gz|zip|bz2|xz|tgz|tar|7z|rar|old|bak))?\Z")),
    ("sftp", re.compile(r"/(?:\.vscode/sftp|sftp-config)\.json\Z")),
    ("env", re.compile(r"/\.(?:pgpass|netrc|git-credentials|bash_history)\Z|/\.gnupg/")),
    # key files of cloud and AI tools
    ("env", re.compile(r"/\.config/gcloud/|/application_default_credentials\.json\Z|/\.composer/auth\.json\Z|/\.(?:s3cfg|boto)\Z|/\.env[0-9]{1,2}\Z|/\.claude/\.credentials\.json\Z|/\.codex/auth\.json\Z|\A/(?:gcp|gcloud|google|aws|azure|firebase|vertex(?:-?ai)?|gemini|openai|anthropic)[-_](?:cloud[-_])?(?:credentials?|service[-_]?account|adminsdk)(?:[-_]key)?\.json\Z")),
)
_NEVER_ANYWHERE_RX = re.compile(r"\A/etc/(?:passwd|shadow)-?\Z|\A/proc/(?:self/|[0-9]+/(?:environ|cmdline|maps)\Z)|\A/(?:c:/)?(?:windows/)?(?:win|boot)\.ini\Z|\A/run/secrets/|(?:169\.254\.169\.254|metadata\.google\.internal)/(?:latest|computemetadata|metadata|opc|openstack)(?:/|\Z)")
# What a path that leads above the web root is after. Without one of these it is a wrong link (`/../img/a.png`), which some
# HTTP clients send as it stands.
_NEVER_CLIMB_RX = re.compile(r"\.\.(?:\\|%2f|%5c)|/etc/(?:passwd|shadow|group|hosts|hostname|issue|crontab)-?\Z|/etc/(?:nginx|apache2|ssh|mysql)/|/proc/(?:self/|(?:version|cpuinfo|[0-9]+/(?:environ|cmdline|maps))\Z)|/run/secrets/|(?:win|boot)\.ini\Z")
# Link previews and search engines fetch whatever address somebody posted.
_NEVER_PREVIEW_RX = re.compile(r"facebookexternalhit|slackbot|slack-imgproxy|kakaotalk-scrap|telegrambot|twitterbot|discordbot|linkedinbot|whatsapp|googlebot|bingbot|yeti/|naverbot|daum|applebot", re.I)
_NEVER_SEP_RX = re.compile(r"[/\\]|%2f|%5c")


def _climbs_out(pl: str) -> bool:
    """True when the `..` of a path lead above the web root. A `..` that stays inside it can come from a client that
    joins URLs badly."""
    if ".." not in pl:
        return False
    depth = 0
    for s in _NEVER_SEP_RX.split(pl):
        if s == "..":
            depth -= 1
            if depth < 0:
                return True
        elif s and s != ".":
            depth += 1
    return False


# Every pattern above needs one of these; one look for them is cheaper than all the patterns on an ordinary path.
_NEVER_HINT_RX = re.compile(r"/\.|\.\.|/id_|\.sql|wp-config|sftp-config|/etc/|/proc/|\.ini\Z|/run/|169\.254\.|metadata\.|credential|service[-_]?account|adminsdk")


def _never_path(pl: str) -> str:
    if not _NEVER_HINT_RX.search(pl):
        return ""
    if _NEVER_ANYWHERE_RX.search(pl) or (_NEVER_CLIMB_RX.search(pl) and _climbs_out(pl)):
        return "env"
    for kind, rx in _NEVER_FILES:
        if rx.search(pl):
            return "" if _NEVER_SHOWN_RX.search(pl) else kind
    return ""


_DECOY_KINDS = _DECOY_SPEC["kinds"]
_DECOY_WORLD = _DECOY_SPEC["world"]
_LEGACY_KINDS = {"git": "git_config", "aws": "aws_credentials", "backup": "env", "actuator": "actuator_env"}
_NOTICE_PREFIX = {"env": "# ", "aws_credentials": "# ", "php": "// ", "sql": "-- "}
def mint_headless_bypass(secret: str, now_s: int | None = None) -> str:
    """Create a 5-minute HMAC-signed `x-redme-shield-bypass` header (`v1.<ts>.<hmac>`). Never sends the raw secret."""
    s = str(secret or "").strip()
    if len(s) < 16:
        raise ValueError("bypass_token must be at least 16 characters")
    ts = str(int(time.time()) if now_s is None else int(now_s))
    key = hashlib.sha256(s.encode("utf-8")).digest()
    mac = hmac.new(key, f"shield-bypass:{ts}".encode("utf-8"), hashlib.sha256).hexdigest()
    return f"v1.{ts}.{mac}"


def _verify_bypass_token(raw, digest: bytes | None, now_s: int | None = None) -> bool:
    if digest is None or not isinstance(raw, str):
        return False
    got = raw.strip()
    if len(got) < 16 or len(got) > 256:
        return False
    if got.startswith("v1."):
        parts = got.split(".")
        if len(parts) != 3 or not (9 <= len(parts[1]) <= 12 and parts[1].isascii() and parts[1].isdigit()) or len(parts[2]) != 64:
            return False
        try:
            got_b = bytes.fromhex(parts[2])
        except ValueError:
            return False
        now = int(time.time()) if now_s is None else int(now_s)
        if abs(now - int(parts[1])) > 300:
            return False
        want = hmac.new(digest, f"shield-bypass:{parts[1]}".encode("utf-8"), hashlib.sha256).digest()
        return hmac.compare_digest(got_b, want)
    return hmac.compare_digest(hashlib.sha256(got.encode("utf-8", "replace")).digest(), digest)


# Default User-Agent strings of public scanning tools (the tool names themselves, plus one well-known payload
# pattern). Observed and reported by default; refusing them is opt-in (`scanner_ua="block"`).
_SCANNER_UAS = ("feroxbuster", "gobuster", "wpscan", "whatweb", "fuzz faster u fool", "nikto", "sqlmap", "nuclei", "dirbuster", "wfuzz", "masscan", "zgrab", "nmap scripting engine", "() { :;")
_SCANNER_UA_RX = re.compile("|".join(re.escape(x) for x in _SCANNER_UAS), re.I)
# Explicit headless browser / automation framework User-Agents. Observed by default; refusing is opt-in (`headless_ua="block"`).
_HEADLESS_UAS = ("headlesschrome", "playwright", "puppeteer", "selenium", "phantomjs", "chromedp", "cypress", "webdriver")
_HEADLESS_UA_RX = re.compile("|".join(re.escape(x) for x in _HEADLESS_UAS), re.I)
_HEX32_RX = re.compile(r"[0-9a-f]{32}\Z")
_BASIC_RX = re.compile(r"basic ", re.I)
_PCT5F_RX = re.compile(r"%5f", re.I)
_SECRET_QKEY_RX = re.compile(
    r"(?:^(?:code|state|nonce|sig|signature|auth|authorization|jwt|sid|session|key|apikey|api_key|pwd|passwd)$"
    r"|token|secret|password|apikey|api_key)",
    re.I,
)
_PATH_WORD_RX = re.compile(r"\.?[a-z][a-z0-9._-]{0,23}\Z")
_QKEY_RX = re.compile(
    r"(?:^(?:code|state|nonce|sig|signature|auth|authorization|jwt|sid|session|key|apikey|api_key|pwd|passwd)$"
    r"|token|secret|password|apikey|api_key)",
    re.I,
)
_PATH_WORD_RX = re.compile(r"\.?[a-z][a-z0-9._-]{0,23}\Z")
# A word is reported in the letter case it was asked for when its only capitals are first letters: every part
# between `.`, `_` and `-` is lower case, or one capital followed by lower case (`Team`, `Deploy.yml`). Capitals
# anywhere else are what a token or a code looks like, and such a segment is replaced.
_PATH_CASED_RX = re.compile(r"\.?(?:[A-Z]?[a-z0-9]*)(?:[._-][A-Z]?[a-z0-9]*)*\Z")
_QKEY_RX = re.compile(r"[a-z_][a-z0-9_.\[\]-]*\Z")
_SBOM_NAME_RX = re.compile(r"[a-z0-9][a-z0-9._-]{0,119}\Z")
_SBOM_VER_RX = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+_!-]{0,63}\Z")
_CANARY_SCAN_BYTES = 65536
_CANARY_MAX_WINDOWS = 32
_CANARY_MAX_CHECKS = 8  # candidates verified per request, over all headers, query and path together
_CANARY_MAX_HEADERS = 64
_CANARY_MAX_PREFIXES = 256  # places per request where the canary prefix stands without a canary after it
_CREDENTIAL_HEADER_RX = re.compile(r"auth|key|token|secret|passw|credential")
_CANARY_STUFFED = "000000000000"  # stands for the nonce when a request was filled with look-alike tokens
# A planted canary: a value the operator stores where no honest client reads it (a made-up admin row, an unused
# entry of a secret store). It is a canary followed by its own name in hex, so every worker that shares the seed can
# say which one came back, without a table (the name is not readable in it). Kinds: k an API key, b a bearer token,
# s a session token, r a reset token.
_PLANTED_KINDS = {"key": "k", "bearer": "b", "session": "s", "reset": "r"}
_PLANTED_LABEL_RX = re.compile(r"[a-z0-9][a-z0-9_.-]{0,23}\Z")
_PLANTED_TAIL_RX = re.compile(r"(?:[0-9a-f]{2}){2,25}")
# A path in one of these forms is not settled: a dot segment (also one that ends at a `;`), a doubled or encoded
# slash, a backslash, an encoded dot, or a control character (as it is or encoded). Applied to the lower-case path.
_UNSETTLED_PATH_RX = re.compile(r"/\.{1,2}(?:[/;]|\Z)|//|\\|%2f|%5c|%2e|[\x00-\x1f\x7f]|%[01][0-9a-f]|%7f")
_CTL_RX = re.compile(r"[\x00-\x1f\x7f]")
_Q_SUB_MAX = 64    # quarantined addresses per IPv4 /24, and quarantined IPv6 /64s per /48
_Q_WIDE_56_AFTER = 8  # quarantined /64s of one /56 after which the whole /56 is quarantined
_Q_WIDE_MAX = 1024    # wide quarantines held at once
_EV_RESERVE = 5.0  # of the 20 reports to the rule server a process may have ready, these are kept for a canary replay
_ETAG_RX = re.compile(r"[\x21-\x7e]{1,128}\Z")
_CACHE_MAGIC = b"redme-shield-cache 2 "


_SEC_FETCH_SITE_VALUES = frozenset(("cross-site", "same-origin", "same-site", "none"))
# White space as JavaScript reads it (`\s`, `trim()`), so that this engine and the Node.js one agree on every header value.
_JS_SPACE = "\t\n\v\f\r \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
_ORIGIN_RX = re.compile(r"(?:null|[a-z][a-z0-9+.-]{0,31}://[^" + re.escape(_JS_SPACE) + r"/]{1,255})", re.I | re.A)


def _first_value(v) -> str:
    """The value of a header, or the first one when it was given more than once (a list)."""
    if isinstance(v, str):
        return v
    return v[0] if isinstance(v, (list, tuple)) and v and isinstance(v[0], str) else ""


_PAGE_PART_DESTS = frozenset(("image", "img", "script", "style", "font", "audio", "video", "track", "embed", "object"))


def _header_shape(hdr: dict) -> str:
    """A few words that say how a request was put together, for a report: the kind of Accept it carries (`ac:html`,
    `ac:json`, `ac:any`, `ac:other`), whether it has Accept-Language (`al`), fetch metadata of a browser (`sf`, or
    `sf:xsite` for a request from another site or for a part of a page: an image, a script), client hints (`ch`), and
    whether an Authorization header (`au`) or a Cookie header (`ck`) is present.
    The words come from this fixed list, joined by `|`. No value of a header is part of it."""
    bits = []
    ac = str(hdr.get("accept") or "")[:512].lower()
    if "text/html" in ac:
        bits.append("ac:html")
    elif "application/json" in ac:
        bits.append("ac:json")
    elif "*/*" in ac:
        bits.append("ac:any")
    elif ac:
        bits.append("ac:other")
    if "accept-language" in hdr:
        bits.append("al")
    if "sec-fetch-site" in hdr or "sec-fetch-dest" in hdr or "sec-fetch-mode" in hdr or "sec-fetch-user" in hdr:
        xsite = str(hdr.get("sec-fetch-site") or "").strip().lower() == "cross-site" or str(hdr.get("sec-fetch-dest") or "").strip().lower() in _PAGE_PART_DESTS
        bits.append("sf:xsite" if xsite else "sf")
    if "sec-ch-ua" in hdr or "sec-ch-ua-mobile" in hdr or "sec-ch-ua-platform" in hdr:
        bits.append("ch")
    if "authorization" in hdr:
        bits.append("au")
    if "cookie" in hdr:
        bits.append("ck")
    return "|".join(bits)


def _plain_headers(raw):
    """The headers of a request as the engine reads them (lower-case name, one text per name), from whatever an
    application holds: any mapping (any letter case, text or bytes, a value or a list of values) or a list of
    (name, value) pairs. None when it is none of these: "could not be read" is not "has no headers"."""
    if raw is None:
        return None
    try:
        pairs = raw.items() if hasattr(raw, "items") else raw
        out: dict = {}
        n = 0
        for pair in pairs:
            k, v = pair
            n += 1
            if n > 256:
                break
            if isinstance(k, bytes):
                k = k.decode("latin1")
            if isinstance(v, bytes):
                v = v.decode("latin1")
            elif isinstance(v, (list, tuple)):
                v = ", ".join(x.decode("latin1") if isinstance(x, bytes) else str(x) for x in v)
            if not isinstance(k, str) or not isinstance(v, (str, int)):
                continue
            name = k.lower()
            out[name] = f"{out[name]}, {v}" if name in out else str(v)
        return out
    except Exception:
        return None


def _sent_by_browser(hdr: dict, page_load: bool = True) -> bool:
    """True when the request was assembled by a web browser: it carries Sec-Fetch-Site or Origin in the form a browser
    writes them, or (`page_load`) Upgrade-Insecure-Requests: 1, which a browser sends with a page load, also to
    plain-http sites, where Sec-Fetch-Site is left out. A page - another site's, or the application's own script
    copying a value out of a link - can make a browser ask for any path and put a value into a URL, a cookie or a Basic
    credential, so such a request does not prove who wanted it. Requests from tools carry none of these headers.
    `page_load` is False where a page load cannot be the cause: a page cannot make a browser load a page with a
    credential header of its own choosing (other than Basic, through the address)."""
    sfs = _first_value(hdr.get("sec-fetch-site"))
    if sfs and sfs.strip(_JS_SPACE).lower() in _SEC_FETCH_SITE_VALUES:
        return True
    origin = _first_value(hdr.get("origin"))
    if origin and len(origin) <= 300 and _ORIGIN_RX.fullmatch(origin.strip(_JS_SPACE)):
        return True
    return page_load and _first_value(hdr.get("upgrade-insecure-requests")).strip(_JS_SPACE) == "1"


_CDN_MARKER_HEADERS = ("cf-ray", "cf-connecting-ip", "cdn-loop", "x-amz-cf-id", "x-vercel-id", "fastly-client-ip", "true-client-ip", "x-azure-fdid", "x-akamai-edgescape")
_HOST_RX = re.compile(r"[A-Za-z0-9.-]{1,253}\Z")
_NO_STORE = [("Cache-Control", "private, no-store")]


class _Decision(tuple):
    """(status, content_type, body) plus `.headers`: extra response headers as (name, value) pairs."""

    headers: list = []


def _decision(status, content_type, body, headers):
    d = _Decision((status, content_type, body))
    d.headers = headers
    return d

# Server-pushed rules are refused when they are generic enough to match ordinary traffic.
_BENIGN_UAS = (
    "mozilla/5.0 (windows nt 10.0; win64; x64) applewebkit/537.36 (khtml, like gecko) chrome/131.0.0.0 safari/537.36 edg/131.0.0.0",
    "mozilla/5.0 (macintosh; intel mac os x 10_15_7) applewebkit/605.1.15 (khtml, like gecko) version/18.1 safari/605.1.15",
    "mozilla/5.0 (x11; linux x86_64; rv:133.0) gecko/20100101 firefox/133.0",
    "mozilla/5.0 (iphone; cpu iphone os 18_1 like mac os x) applewebkit/605.1.15 (khtml, like gecko) version/18.1 mobile/15e148 safari/604.1",
    "mozilla/5.0 (linux; android 14; sm-s928n) applewebkit/537.36 (khtml, like gecko) chrome/131.0.0.0 mobile safari/537.36 samsungbrowser/27.0",
    "mozilla/5.0 (compatible; googlebot/2.1; +http://www.google.com/bot.html)",
    "mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
    "mozilla/5.0 (compatible; yeti/1.1; +https://naver.me/spd)",
    "stripe/1.0 (+https://stripe.com/docs/webhooks)",
    "mozilla/5.0+(compatible; uptimerobot/2.0; http://www.uptimerobot.com/)",
    "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)",
    "slackbot-linkexpanding 1.0 (+https://api.slack.com/robots)",
    "kube-probe/1.31", "elb-healthchecker/2.0", "googlehc/1.0",
)
_BENIGN_PATHS = (
    "/", "/index.html", "/favicon.ico", "/robots.txt", "/sitemap.xml", "/manifest.json", "/api/", "/static/", "/assets/",
    "/_next/", "/public/", "/images/", "/css/", "/js/", "/health", "/healthz", "/login", "/logout", "/signup", "/auth/",
    "/oauth/", "/webhook", "/webhooks/", "/graphql", "/.well-known/", "/admin/", "/app/", "/docs/", "/v1/", "/v2/",
    # routes most applications have
    "/home", "/about", "/contact", "/pricing", "/blog/", "/search", "/products/", "/product/", "/cart", "/checkout",
    "/orders/", "/account/", "/accounts/", "/profile", "/settings", "/dashboard", "/users/", "/user/", "/register",
    "/password/", "/media/", "/uploads/", "/files/", "/download/", "/img/", "/fonts/", "/dist/", "/build/", "/v3/",
)
# Folders nearly every application serves from. A path rule inside one of them must name at least four characters
# of what follows, so that a rule cannot cover a whole folder with one or two letters.
_BENIGN_DIRS = tuple(p for p in _BENIGN_PATHS if len(p) > 1 and p.endswith("/"))
_BENIGN_UAS_FOLDED = tuple(re.sub(r"[0-9]+", "0", u) for u in _BENIGN_UAS)
_BENIGN_PATHS_BARE = frozenset(p[:-1] if len(p) > 1 and p.endswith("/") else p for p in _BENIGN_PATHS)


def _under_benign_dir(v: str) -> bool:
    for d in _BENIGN_DIRS:
        if not v.startswith(d):
            continue
        rest = v[len(d):]
        # one level of a version or language folder (`/api/v1/`, `/docs/en/`) is still the same folder
        cut = rest.find("/")
        if 0 <= cut <= 3:
            rest = rest[cut + 1:]
        rest = rest.rstrip("/")
        # ... and so is a common route below it (`/api/login`, `/app/settings`)
        if len(rest) < 4 or f"/{rest}" in _BENIGN_PATHS_BARE:
            return True
    return False


def rule_is_too_broad(kind: str, value: str) -> bool:
    v = str(value or "").lower()
    if kind == "ua":
        if len(v) < 4 or len(v) > 128 or any(v in u for u in _BENIGN_UAS):
            return True
        # The same test with every run of digits folded to one: a rule that names a browser by a version number
        # (`chrome/14`) matches ordinary traffic as much as one that names the browser.
        folded = re.sub(r"[0-9]+", "0", v)
        return any(folded in u for u in _BENIGN_UAS_FOLDED)
    if kind == "prefix":
        return (len(v) < 4 or len(v) > 256 or not v.startswith("/") or any(p.startswith(v) for p in _BENIGN_PATHS)
                or _under_benign_dir(v))
    if kind == "decoy":
        if len(v) < 2 or len(v) > 256 or not v.startswith("/"):
            return True
        bare = v[:-1] if len(v) > 1 and v.endswith("/") else v
        return v in _BENIGN_PATHS or bare in _BENIGN_PATHS_BARE or _under_benign_dir(v)
    return True


class _RefuseRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "redirects disabled", headers, fp)


_OPENER = urllib.request.build_opener(_RefuseRedirects)


def shape_path(path: str, words: bool = True) -> str:
    """What a path looks like, without what it says. Segments that read like a dictionary word of a URL scheme
    (`wp-login.php`, `.env`, `api`) are kept — that is what attack probes consist of; anything else (tokens, ids,
    e-mail addresses, file names, non-ASCII text) becomes `~<length>`. With `words=False` every segment does."""
    out = []
    for seg in (path or "/")[:512].split("/")[:12]:
        if not seg:
            out.append("")
        elif words and sum(1 for ch in seg if "0" <= ch <= "9") <= 3 and _PATH_WORD_RX.match(seg):
            out.append(seg)
        else:
            out.append(f"~{len(seg)}")
    return "/".join(out)[:180] or "/"


def _ascii_host(host: str) -> str:
    """A host name in its ASCII (IDNA) form, so that `bücher.example` and `xn--bcher-kva.example` are one host.
    Sharp s, final sigma and the zero-width joiners are folded first, as registries treat them as equivalent."""
    folded = host.replace("\u00df", "ss").replace("\u03c2", "\u03c3").replace("\u200d", "").replace("\u200c", "")
    # A label longer than 63 characters is not a valid host name: skip the (slow) IDNA step for it.
    if folded.isascii() or any(len(label) > 63 for label in folded.split(".")):
        return folded
    try:
        return folded.encode("idna").decode("ascii")
    except Exception:
        return folded


def canonical_email(address: str) -> str:
    """One spelling per mailbox, so that a blocklist entry matches however the address was typed: Unicode NFKC
    (full-width letters, `＠`, `．` become ASCII), look-alike full stops, no white space, lower case; dots around
    the host removed; `+tag` dropped where the provider ignores it; Gmail's dots dropped and googlemail.com read as
    gmail.com. Bounded: only the first _MAX_EMAIL characters are examined."""
    typed = str(address or "")[: _MAX_EMAIL * 4]
    text = unicodedata.normalize("NFKC", typed).strip()[:_MAX_EMAIL]
    text = "".join(text.translate(_FULL_STOP_LOOKALIKES).split()).lower()
    cut = text.rfind("@")
    if cut < 0:
        return text
    mailbox, host = text[:cut], _ascii_host(text[cut + 1:].strip("."))
    gmail = host in ("gmail.com", "googlemail.com")
    tag = mailbox.find("+")
    if tag >= 0 and (gmail or host in _SUBADDRESS_HOSTS):
        mailbox = mailbox[:tag]
    if gmail:
        mailbox, host = mailbox.replace(".", ""), "gmail.com"
    return mailbox + "@" + host


def email_hash(address: str) -> str:
    """SHA-256 of the canonical spelling, lower-case hex: the form in which addresses appear in a blocklist."""
    return hashlib.sha256(canonical_email(address).encode()).hexdigest()


# ---- sign-up risk (see Shield.signup_risk) -----------------------------------------------------------------------------
# The same rules, in the same order, in every engine: tests/signup_vectors.json is run by all five. Text is looked at
# as ASCII characters, one at a time and without a pattern, so the work is bounded by the lengths below.
_SIGNUP_MAX_TEXT = 200          # characters of a name or an organisation that are looked at (an e-mail: _MAX_EMAIL)
_SIGNUP_MAX_ENTRIES = 4096      # networks, and counters, remembered at a time; the oldest goes first
_SIGNUP_WINDOW_S = 86400        # how long a sign-up is remembered
_SIGNUP_STAMP_S = 6 * 3600      # a time this close to now is a stamp made for this sign-up
_SIGNUP_OLD_STAMP_S = 30 * 86400  # further away than this a number of 10 or 13 digits is not read as a time
_SIGNUP_MAX_COUNTERS = 4        # counters of one mailbox that are looked at
# Words that say what is being tested. Left out on purpose, because people and organisations are called so or write so:
# test, tester, qa, demo, hacker, exploit, pentest and its forms, and every short form that is also somebody's initials.
_SIGNUP_WORDS = frozenset(("privesc",))
_SIGNUP_ROLES = frozenset(("victim", "attacker"))   # count only with a number after them


def _signup_text(value, limit: int) -> str:
    """The first `limit` characters as ASCII: a Latin letter with a mark (U+00C0 to U+023F) becomes "z", so that it
    still belongs to its word, and any other character a space. "" for anything that is not a string."""
    if not isinstance(value, str):
        return ""
    return "".join([c if c < "\x80" else "z" if "\u00c0" <= c <= "\u023f" else " " for c in value[:limit]])


def _signup_runs(text: str) -> list:
    """Every run of digits in `text`, whole."""
    out = []
    start = -1
    for i, c in enumerate(text + " "):
        if "0" <= c <= "9":
            if start < 0:
                start = i
        elif start >= 0:
            out.append(text[start:i])
            start = -1
    return out


def _signup_ordinary(d: str) -> bool:
    """True for a run of 5 to 8 digits that people write for other reasons than counting: a repeated group (88888,
    2525, 606606), a sequence (23456, 87654, 90123), a date in any common order, or a number that starts with a year
    (a student number)."""
    n = len(d)
    if any(d[p:] == d[:-p] for p in range(1, n // 2 + 1)):
        return True
    steps = {(int(d[i]) - int(d[i - 1])) % 10 for i in range(1, n)}
    if steps == {1} or steps == {9}:
        return True

    def month(x):
        return "01" <= x <= "12"

    def day(x):
        return "01" <= x <= "31"
    if n == 6:
        a, b, c = d[:2], d[2:4], d[4:]
        return (month(b) and (day(c) or day(a))) or (month(a) and day(b)) or (a in ("19", "20") and month(c))
    if n >= 7 and d[:2] in ("19", "20"):
        return True
    if n == 8 and d[4:6] in ("19", "20"):
        return (month(d[:2]) and day(d[2:4])) or (day(d[:2]) and month(d[2:4]))
    return False


def _signup_plain(text: str) -> str:
    """Letters and digits only, lower case."""
    return "".join([c for c in text if c.isalnum()]).lower()


_SIGNUP_EDGE = "".join(map(chr, range(33)))               # what is cut off at both ends of an address: U+0000 to U+0020
_SIGNUP_LOWER = {c: c + 32 for c in range(65, 91)}        # A to Z only: the same in every engine and every locale


def _signup_mailbox(email: str) -> str:
    """One person's spellings of one mailbox (A to Z in either case, dots, +tag, spaces around it) as one text."""
    typed = email[:_MAX_EMAIL].strip(_SIGNUP_EDGE)
    at = typed.rfind("@")
    return (typed[:at].partition("+")[0].replace(".", "") + typed[at:]).translate(_SIGNUP_LOWER)


def _signup_ip(ip) -> str:
    """The address as text for the parser. "" when it holds anything but printable ASCII."""
    s = ip[:256].strip(_SIGNUP_EDGE) if isinstance(ip, str) else ""
    return s if all(" " <= c <= "~" for c in s) else ""


def _signup_wording(text: str) -> set:
    """What in `text` is test wording: "" for one of the words above, the number for a role with a number. A whole word counts. A word ends where the letters end, or where a
    new one starts inside them (MOSSPrivEsc is MOSS, Priv, Esc); two such parts are also read together (PrivEsc)."""
    out: set = set()
    n = len(text)
    i = 0
    while i < n:
        if not text[i].isalpha():
            i += 1
            continue
        e = i
        starts = [i]
        while e < n and text[e].isalpha():
            if e > i and text[e].isupper() and (text[e - 1].islower() or (e + 1 < n and text[e + 1].islower())):
                starts.append(e)
            e += 1
        word = text[i:e].lower()
        number = (_signup_runs(text[e:]) or [""])[0] if text[e:e + 1].isdigit() or text[e + 1:e + 2].isdigit() else ""
        ends = starts[1:] + [e]
        for at, end in [(i, e), *((at, end) for k, at in enumerate(starts) for end in ends[k:k + 2])]:
            part = word[at - i:end - i]
            if part in _SIGNUP_WORDS:
                out.add("")
            elif number and end == e and part in _SIGNUP_ROLES:
                out.add(number)
        i = e
    return out


def collect_runtime_sbom() -> dict[str, object]:
    """What the app runs on: names and versions of the installed Python distributions, and whether the process is
    root. Standard library only. A distribution whose metadata cannot be read, or whose name or version does not
    read like one, is left out; at most 600 are reported; any failure reports what was found so far."""
    found = {}
    try:
        from importlib import metadata
        for item in metadata.distributions():
            try:
                label = re.sub(r"[-_.]+", "-", str(item.metadata["Name"] or "").strip()).lower()  # PEP 503 form
                version = str(item.version or "").strip()
            except Exception:
                continue
            if _SBOM_NAME_RX.match(label) and _SBOM_VER_RX.match(version):
                found[label] = version
    except Exception:
        pass
    try:
        uid = int(os.geteuid()) if hasattr(os, "geteuid") else -1
    except Exception:
        uid = -1
    return {
        "running_as_root": uid == 0,
        "runtime_info": {"sdk": f"py/{VERSION}", "runtime": "python/" + sys.version.partition(" ")[0][:24], "uid": uid},
        "packages": [{"ecosystem": "PyPI", "name": n, "version": found[n]} for n in sorted(found)[:600]],
    }


def _parse_ip(raw: str | None):
    if not raw:
        return None
    s = raw if len(raw) <= 256 else raw[:256]
    s = s.split(",")[0].strip()
    if s.startswith("[") and "]" in s:
        s = s[1:s.index("]")]
    elif s.count(":") == 1 and "." in s:
        s = s.split(":", 1)[0]
    if "%" in s:
        if ":" not in s:
            return None  # a zone identifier exists only on IPv6 addresses
        s = s.split("%", 1)[0]  # zone ids never take part in a comparison
    try:
        a = ipaddress.ip_address(s)
        if a.version == 6 and a.ipv4_mapped:
            a = a.ipv4_mapped
        return a
    except ValueError:
        return None


_RFC1918_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("fc00::/7"),
)


def _is_protected_ip(a) -> bool:
    if a is None:
        return True
    if a.version == 4:
        # Integer comparisons instead of network objects: this runs several times per request.
        n = int(a)
        top = n >> 24
        return (top == 10 or top == 127 or n == 0 or 224 <= top <= 239 or (n >> 20) == 0xAC1 or (n >> 16) == 0xC0A8
                or (n >> 16) == 0xA9FE or (n >> 22) == 0x191)
    if a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified:
        return True
    return any(a in n for n in _RFC1918_NETS if n.version == 6)


def _q_name(n: int, plen: int) -> str:
    """The canonical text of the network of `plen` bits (at most 64) that holds the IPv6 /64 whose first 64 bits are
    `n`: lower case, trailing zero groups compressed. The first group is never zero (global unicast space)."""
    n = (n >> (64 - plen)) << (64 - plen)
    g = [n >> 48, (n >> 32) & 0xFFFF, (n >> 16) & 0xFFFF, n & 0xFFFF]
    while not g[-1]:
        g.pop()
    return ":".join(["%x" % x for x in g]) + "::/%d" % plen


def _q_key(a, sa: str) -> str:
    """The name an address has in the quarantine tables. An IPv6 address in global unicast space (2000::/3, Teredo
    2001::/32 left out) is named by its /64, because whoever holds one such address holds the whole /64. Every
    other address is named by itself."""
    if a.version == 4:
        return sa
    n = int(a) >> 64
    if (n >> 61) != 1 or (n >> 32) == 0x20010000:
        return sa
    # The network address in its canonical text (see _q_name), written out here because this runs for every IPv6
    # request while an address is quarantined: the first group is never zero, the last often is.
    g = [n >> 48, (n >> 32) & 0xFFFF, (n >> 16) & 0xFFFF, n & 0xFFFF]
    while not g[-1]:
        g.pop()
    return ":".join(["%x" % x for x in g]) + "::/64"


def _q_wide_names(a) -> tuple:
    """The two wider names a client that is named by its /64 can be quarantined under, (its /56, its /48). An empty
    tuple for every other address."""
    if a.version == 4:
        return ()
    n = int(a) >> 64
    if (n >> 61) != 1 or (n >> 32) == 0x20010000:
        return ()
    return (_q_name(n, 56), _q_name(n, 48))


def _q_net(key: str, plen: int = 48) -> str:
    """The wider network a quarantine name is counted under: the /24 of an IPv4 address, the /48 (or, with `plen` 56,
    the /56) of an IPv6 /64. '' for a name that is not counted."""
    if ":" not in key:
        return key[:key.rfind(".") + 1]
    if key.endswith("/64"):
        try:
            return _q_name(int(ipaddress.IPv6Address(key[:-3])) >> 64, plen)
        except ValueError:
            return ""
    return ""


def _event_path(path: str) -> str:
    """A path as `on_event` and `stats().recent` show it: cut to 120 characters, control characters replaced."""
    p = path[:120]
    return _CTL_RX.sub("?", p) if _CTL_RX.search(p) else p


def _is_protected_net(n) -> bool:
    if n.is_loopback or n.is_link_local or n.is_multicast or n.is_unspecified:
        return True
    return any(n.overlaps(p) for p in _RFC1918_NETS if p.version == n.version)


class _IpSet:
    """Address set with O(1) lookups per prefix length: exact addresses in a set, CIDRs bucketed by prefix length
    (at most 33 IPv4 hash lookups per query however many ranges are loaded), IPv6 CIDRs in a short list."""

    __slots__ = ("exact", "v4", "v6", "cidr_count")

    def __init__(self):
        self.exact: set[str] = set()
        self.v4: dict[int, set[int]] = {}
        self.v6: list[tuple[int, int]] = []
        self.cidr_count = 0

    def __len__(self) -> int:
        return len(self.exact) + self.cidr_count

    def add(self, spec, min_v4: int = 0, min_v6: int = 0, skip_protected: bool = False) -> bool:
        raw = str(spec or "").strip()[:64]
        if not raw:
            return False
        if "/" not in raw:
            a = _parse_ip(raw)
            if a is None or (skip_protected and _is_protected_ip(a)):
                return False
            self.exact.add(str(a))
            return True
        try:
            n = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            return False
        if n.prefixlen < (min_v4 if n.version == 4 else min_v6) or (skip_protected and _is_protected_net(n)):
            return False
        if n.version == 4:
            shift = 32 - n.prefixlen
            self.v4.setdefault(shift, set()).add(int(n.network_address) >> shift)
        else:
            # A range of a block list lies in global unicast space (2000::/3): nothing else is a client on the internet.
            if skip_protected and (int(n.network_address) >> 125) != 1:
                return False
            shift = 128 - n.prefixlen
            self.v6.append((int(n.network_address) >> shift, shift))
        self.cidr_count += 1
        return True

    def has(self, a, sa: str) -> bool:
        if sa in self.exact:
            return True
        if not self.cidr_count:
            return False
        n = int(a)
        if a.version == 4:
            for shift, nets in self.v4.items():
                if (n >> shift) in nets:
                    return True
            return False
        return any((n >> shift) == net for net, shift in self.v6)


def _build_ip_set(items) -> _IpSet:
    s = _IpSet()
    for it in list(items or [])[:4096]:
        s.add(it)
    return s


def _as_list(v) -> list:
    return v if isinstance(v, list) else []


# ---- Known crawlers ------------------------------------------------------------------------------------------------
# Search engines, link-preview fetchers and AI crawlers are recognised by the address a request comes from, never by
# its User-Agent. _CRAWLER_SPEC (near the top of this file) is a snapshot of the ranges each operator publishes: `src`
# says where; `ops` holds, per operator, its id, the number of published entries and the merged ranges; `dns` holds
# the reverse-DNS rules of the operators that document a reverse-then-forward lookup, `rented` and `sld` the domains
# that cannot be given as a crawler domain. It is rebuilt by tools/gen_crawlers.py
# and the same text is embedded in the Node.js, Python and Go engines. A request from one of these addresses is never
# refused, quarantined or answered with a decoy: the rule that matched is reported ("crawler_pass") and the request
# goes on to the application. Nothing here makes a network call unless refresh_crawler_ranges() is called or DNS
# verification is switched on.
CRAWLER_SNAPSHOT = _CRAWLER_SPEC["date"]  # date of the built-in snapshot, YYYY-MM-DD
_CRAWLER_IDS = tuple(row[0] for row in _CRAWLER_SPEC["ops"])
_CRAWLER_PUBLISHED = {row[0]: row[1] for row in _CRAWLER_SPEC["ops"]}
# A published prefix is accepted only if it is a public range no broader than this (same floor in every engine).
_CRAWLER_MIN_V4 = 12
_CRAWLER_MIN_V6 = 24
_CRAWLER_MAX_BYTES = 1024 * 1024
_CRAWLER_MAX_ENTRIES = 5000
_CRAWLER_DNS_CACHE = 4096   # addresses remembered (verified or not)
_CRAWLER_DNS_FLYING = 8     # lookups in progress at once
_CRAWLER_DNS_PER_BLOCK = 2  # ... of which at most this many for one /24 (IPv4) or /48 (IPv6): the system resolver cannot
#                             be interrupted, so a zone that answers slowly holds its lookups for as long as the resolver waits
_CRAWLER_DNS_STUCK = 24     # A lookup that has run past the time allowed (its answer will be discarded) stops counting
#                             towards the 8 above, so slow zones cannot hold every slot; at most this many such lookups
#                             are left waiting on the resolver at once,
_CRAWLER_DNS_SLOW_S = 300.0  # and no new lookup is started for their /24 or /48 during this time.
_CRAWLER_DNS_SLOW_BLOCKS = 2048
_CRAWLER_DNS_OK_S = 86400.0
_CRAWLER_DNS_NO_S = 3600.0
_CRAWLER_DNS_ERR_S = 300.0
# What an update may bring in (the same numbers in every engine). Entries are counted as written, not merged, so a
# list with overlapping entries counts higher, never lower.
_CRAWLER_GROW = 3              # a list may not grow beyond this many times the one in use ...
_CRAWLER_GROW_ENTRIES = 128    # ... but may always have this many entries,
_CRAWLER_GROW_V4 = 16384       # ... this many IPv4 addresses (a /18)
_CRAWLER_GROW_V6 = 2 ** 18     # ... and this many IPv6 /64s (four /48s)
_CRAWLER_MAX_V4 = 2 ** 21      # one operator: at most 2,097,152 IPv4 addresses (about 0.05% of the address space)
_CRAWLER_MAX_V6 = 2 ** 40      # one operator: at most this many IPv6 /64s (a /24)
_CRAWLER_TOTAL_V4 = 2 ** 22    # all operators together
_CRAWLER_TOTAL_V6 = 2 ** 41
# Domains refused for allow_crawler_domains: names a provider hands to every customer, names anyone can register and
# point at any address, and public suffixes (see tools/gen_crawlers.py for the reasoning; one list for all engines).
_RENTED_PTR = tuple(_CRAWLER_SPEC["rented"])
_PUBLIC_SLD = frozenset(_CRAWLER_SPEC["sld"])
_PUBLIC_SLD_CC = frozenset(f"{_l}.{_cc}" for _l, _ccs in _CRAWLER_SPEC.get("sldcc", {}).items() for _cc in _ccs.split(" "))
_DNS_PREFIXED = tuple(row[0] for row in _CRAWLER_SPEC["dns"] if row[2])
_V4_RESERVED = ((0x00000000, 0x00FFFFFF), (0x0A000000, 0x0AFFFFFF), (0x64400000, 0x647FFFFF), (0x7F000000, 0x7FFFFFFF),
                (0xA9FE0000, 0xA9FEFFFF), (0xAC100000, 0xAC1FFFFF), (0xC0A80000, 0xC0A8FFFF), (0xE0000000, 0xFFFFFFFF))
_DNS_HOST_RX = re.compile(r"[a-z0-9._-]+\Z")
_DNS_LABEL_RX = re.compile(r"[a-z0-9-]+\Z")
_ISO_RX = re.compile(r"[0-9T:.Z+-]{10,35}\Z")


def _crawler_range(text):
    """One published prefix as (version, first, last), or None when it is malformed, not public, or too broad."""
    if not isinstance(text, str):
        return None
    raw = text.strip()
    if not raw or len(raw) > 49 or "%" in raw:
        return None
    host, slash, bits_s = raw.partition("/")
    try:
        a = ipaddress.ip_address(host)
    except ValueError:
        return None
    width = 32 if a.version == 4 else 128
    bits = width
    if slash:
        if not (bits_s.isascii() and bits_s.isdigit() and len(bits_s) <= 3):
            return None
        bits = int(bits_s)
    if bits > width or bits < (_CRAWLER_MIN_V4 if a.version == 4 else _CRAWLER_MIN_V6):
        return None
    span = 1 << (width - bits)
    lo = int(a) // span * span
    hi = lo + span - 1
    if a.version == 4:
        for x, y in _V4_RESERVED:
            if lo <= y and hi >= x:
                return None
    elif lo >> 125 != 1:  # global unicast (2000::/3) only
        return None
    return a.version, lo, hi, bits


def _crawler_space(items) -> tuple:
    """How much address space a list covers: (IPv4 addresses, IPv6 /64s). A /48 is 65,536 /64s."""
    v4 = 0
    v6 = 0.0
    for c in items:
        r = _crawler_range(c)
        if r is None:
            continue
        if r[0] == 4:
            v4 += 1 << (32 - r[3])
        else:
            v6 += 2.0 ** (64 - r[3])
    return v4, v6


def _crawler_domain_fault(d: str) -> str:
    """Why a reverse-DNS domain given in allow_crawler_domains cannot be used ("" when it can). `d` is lower-case,
    without "*." and surrounding dots."""
    labels = d.split(".")
    tld = labels[-1]
    if len(d) < 4 or len(d) > 253 or len(labels) < 2:
        return "not a domain name (at least two labels needed)"
    for lab in labels:
        if not lab or len(lab) > 63 or lab[0] == "-" or lab[-1] == "-" or not _DNS_LABEL_RX.match(lab):
            return "not a valid domain name"
    if tld.isdigit():
        return "not a valid domain name"
    if len(labels) == 2 and len(tld) == 2 and (labels[0] in _PUBLIC_SLD or d in _PUBLIC_SLD_CC):
        return "a public suffix, shared by unrelated sites"
    for r in _RENTED_PTR:
        if d == r or d.endswith("." + r):
            return f"at or under {r}, where names go to every customer or to anyone who registers one"
    for r in _DNS_PREFIXED:
        if d == r or d.endswith("." + r):
            return f"{r} is recognised only by the host-name form its operator documents, which is built in"
    numeric = 0
    for lab in labels:
        groups = sum(1 for g in lab.split("-") if g.isdigit() and g.isascii())
        if groups >= 4 or (groups >= 3 and lab.startswith("ip-")):
            return "a name derived from an IP address"
        numeric = numeric + 1 if lab.isdigit() and lab.isascii() else 0
        if numeric >= 4:
            return "a name derived from an IP address"
    return ""


def _crawler_block(sa: str) -> str:
    """The /24 (IPv4) or /48 (IPv6) a canonical address string belongs to."""
    if ":" in sa:
        try:
            return str(int(ipaddress.ip_address(sa)) >> 80)
        except ValueError:
            return sa
    return sa.rsplit(".", 1)[0]


def _crawler_label_fits(host: str, end: int, pre: str) -> bool:
    """host[:end] must be `pre` followed by one or more of 0-9, a-f and "-" (an address written into the name)."""
    if end <= len(pre) or not host.startswith(pre):
        return False
    for ch in host[len(pre):end]:
        if not ("0" <= ch <= "9" or "a" <= ch <= "f" or ch == "-"):
            return False
    return True


def _build_crawler_table(lists: dict, skip=None) -> dict:
    """Disjoint, sorted ranges with the operator each belongs to. Where two lists overlap, the range that starts
    first (then the operator listed first) names the address. Looked up by binary search."""
    names: list = []
    rows: dict = {4: [], 6: []}
    for op, cidrs in lists.items():
        if skip and op in skip:
            continue
        k = len(names)
        names.append(op)
        for c in cidrs:
            r = _crawler_range(c)
            if r:
                rows[r[0]].append((r[1], k, r[2]))
    table: dict = {"names": names, "size": len(rows[4]) + len(rows[6])}
    for fam in (4, 6):
        los: list = []
        his: list = []
        ops: list = []
        last = -1
        for lo, k, hi in sorted(rows[fam], key=lambda r: (r[0], r[1])):
            if lo > last:
                los.append(lo)
                his.append(hi)
                ops.append(k)
                last = hi
            elif hi > last:
                los.append(last + 1)
                his.append(hi)
                ops.append(k)
                last = hi
        table[fam] = (los, his, ops)
    return table


def _crawler_find(table: dict, a) -> str:
    los, his, ops = table[a.version]
    n = int(a)
    at = bisect.bisect_right(los, n) - 1
    return table["names"][ops[at]] if at >= 0 and n <= his[at] else ""


_builtin_crawler_lists: dict | None = None
_builtin_crawler_table: dict | None = None


def _crawler_lists() -> dict:
    global _builtin_crawler_lists
    if _builtin_crawler_lists is None:
        _builtin_crawler_lists = {row[0]: row[2].split(" ") for row in _CRAWLER_SPEC["ops"]}
    return _builtin_crawler_lists


def _check_crawler_list(items) -> list:
    """Anything that is not a list of valid public prefixes rejects the whole list."""
    if not isinstance(items, list) or not items:
        raise ValueError("empty list")
    if len(items) > _CRAWLER_MAX_ENTRIES:
        raise ValueError("too many entries")
    for c in items:
        if _crawler_range(c) is None:
            raise ValueError("an entry is malformed, not public or too broad")
    return items


def _parse_crawler_list(text: str) -> list:
    """A list as an operator publishes it: {"prefixes":[{"ipv4Prefix":…}|{"ipv6Prefix":…}]} or one prefix per line."""
    out = []
    if text.lstrip().startswith("{"):
        doc = json.loads(text)
        prefixes = doc.get("prefixes") if isinstance(doc, dict) else None
        if not isinstance(prefixes, list):
            raise ValueError("no prefixes")
        for item in prefixes[:_CRAWLER_MAX_ENTRIES + 1]:
            c = None
            if isinstance(item, dict):
                c = item.get("ipv4Prefix")
                if c is None:
                    c = item.get("ipv6Prefix")
            if not isinstance(c, str):
                raise ValueError("an entry has no prefix")
            out.append(c.strip())
    else:
        for line in text.split("\n"):
            c = line.strip()
            if c and c[0] != "#":
                out.append(c)
    return _check_crawler_list(out)


def crawler_operators() -> list:
    """The operators in the built-in snapshot: id, number of published entries, and where the list is published."""
    return [{"id": op, "entries": _CRAWLER_PUBLISHED[op], "url": _CRAWLER_SPEC["src"].get(op)} for op in _CRAWLER_IDS]


def fetch_crawler_ranges(timeout: float = 5.0) -> dict:
    """Downloads the lists the operators publish (fixed https URLs, no redirects, 1 MB and `timeout` seconds per
    list, one after the other). Never raises: an operator whose list could not be fetched or did not validate is
    named in "failed". This is the only function that contacts those hosts, and nothing calls it unless you do."""
    wait = max(0.5, min(30.0, float(timeout or 5.0)))
    ops: dict = {}
    failed: dict = {}
    for op in _CRAWLER_IDS:
        url = _CRAWLER_SPEC["src"].get(op)
        if not url:
            continue
        try:
            if not url.startswith("https://"):
                raise ValueError("https only")
            req = urllib.request.Request(url, headers={"Accept": "application/json, text/plain", "User-Agent": f"redme-shield/{SDK_VERSION} (crawler range update)"})
            deadline = time.monotonic() + wait
            chunks = []
            total = 0
            with _OPENER.open(req, timeout=wait) as r:
                if getattr(r, "status", 200) != 200:
                    raise ValueError(f"HTTP {r.status}")
                while True:
                    b = r.read(65536)
                    if not b:
                        break
                    total += len(b)
                    if total > _CRAWLER_MAX_BYTES:
                        raise ValueError("too large")
                    if time.monotonic() > deadline:
                        raise ValueError("timeout")
                    chunks.append(b)
            ops[op] = _parse_crawler_list(b"".join(chunks).decode("utf-8-sig"))
        except urllib.error.HTTPError as e:
            failed[op] = f"HTTP {e.code}"
            e.close()
        except Exception as e:  # noqa: BLE001 - reported, never raised
            failed[op] = (str(e) or type(e).__name__)[:80]
    return {"format": 1, "updated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "ops": ops, "failed": failed}


class _SystemResolver:
    """The system resolver. LookupError = the name or record does not exist (a definite answer); anything else
    raised = the lookup failed."""

    @staticmethod
    def reverse(ip: str) -> list:
        try:
            name, aliases, _ = socket.gethostbyaddr(ip)
        except socket.herror as e:
            if e.args and e.args[0] in (1, 4):  # HOST_NOT_FOUND, NO_DATA
                raise LookupError("no PTR record") from None
            raise
        except socket.gaierror as e:
            if e.args and e.args[0] in (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", -5)):
                raise LookupError("no PTR record") from None
            raise
        return [name] + list(aliases)

    @staticmethod
    def resolve(host: str, family: int) -> list:
        try:
            infos = socket.getaddrinfo(host, None, socket.AF_INET6 if family == 6 else socket.AF_INET, socket.SOCK_STREAM)
        except socket.gaierror as e:
            if e.args and e.args[0] in (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", -5)):
                raise LookupError("no such host") from None
            raise
        return [i[4][0] for i in infos]



# Paths the rule server tailors to one workspace (the key `tailored` of the rules document, version 1):
#   watch   paths to look at only. A request to one is passed to the application untouched, whatever other list of
#           the rule server names the path, and the middleware reports the class of status the application answered
#           with. A built-in decoy path, or one of the operator's own (`extra_decoys`), stays a decoy;
#   decoys  decoy paths that match as written (`cs: false` asks for the lower-case comparison of the other lists)
#           and only for the methods named (`m`, by default GET and HEAD).
# An entry that fails a check, or carries a field this engine does not know, is dropped by itself; a version this
# engine does not know, or a section over 16 KiB, drops the whole key. The map goes from the lower-case path to
# `[watch path or None, [(p, k, cs, methods), ...]]`.
_TAILORED_CAP = "td1"
_TAILORED_MAX = 64
_TAILORED_BYTES = 16 * 1024
_TAILORED_PATH_RX = re.compile(r"/[\x21-\x7e]{3,255}\Z")
_TAILORED_BAD_RX = re.compile(r"[?#%]|//")
_TAILORED_METHOD_RX = re.compile(r"[A-Z]{1,10}\Z")
_TAILORED_METHODS = ("GET", "HEAD")
_TAILORED_NONE = {"map": {}, "watch": 0, "decoys": 0, "rejected": 0}


def _tailored_path(p) -> bool:
    return isinstance(p, str) and _TAILORED_PATH_RX.match(p) is not None and _TAILORED_BAD_RX.search(p) is None and not p.endswith("/")


def _compile_tailored(sec) -> dict:
    out: dict = {"map": {}, "watch": 0, "decoys": 0, "rejected": 0}
    if not isinstance(sec, dict) or type(sec.get("v")) not in (int, float) or sec.get("v") != 1:
        return out
    try:
        size = len(json.dumps(sec, separators=(",", ":"), ensure_ascii=False).encode("utf-8", "surrogatepass"))
    except Exception:
        return out
    if size > _TAILORED_BYTES:
        return out
    tmap = out["map"]
    for it in _as_list(sec.get("watch"))[:_TAILORED_MAX]:
        # A built-in decoy path is never one to look at: nothing the rule server sends switches a built-in decoy off.
        if not isinstance(it, dict) or len(it) != 1 or not _tailored_path(it.get("p")) or it["p"].lower() in _EDGE_DECOYS:
            out["rejected"] += 1
            continue
        e = tmap.setdefault(it["p"].lower(), [None, []])
        if e[0] is None:
            e[0] = it["p"]
            out["watch"] += 1
    for it in _as_list(sec.get("decoys"))[:_TAILORED_MAX]:
        if not isinstance(it, dict) or not _tailored_path(it.get("p")) or rule_is_too_broad("decoy", it["p"]):
            out["rejected"] += 1
            continue
        k, cs, m = it.get("k"), it.get("cs"), it.get("m")
        ok = all(name in ("p", "k", "cs", "m") for name in it)
        if "k" in it and not isinstance(k, str):
            ok = False
        if "cs" in it and not isinstance(cs, bool):
            ok = False
        if "m" in it and not (isinstance(m, list) and 1 <= len(m) <= 8 and all(isinstance(x, str) and _TAILORED_METHOD_RX.match(x) for x in m)):
            ok = False
        if not ok:
            out["rejected"] += 1
            continue
        tmap.setdefault(it["p"].lower(), [None, []])[1].append((it["p"], str(k or "env")[:16], cs is not False, tuple(m) if m else _TAILORED_METHODS))
        out["decoys"] += 1
    return out


def _compile_lists(doc: dict, tailored: bool = False) -> dict:
    block = _IpSet()
    rejected = 0
    for raw in _as_list(doc.get("ip"))[:50000]:
        a = _parse_ip(str(raw))
        if a and not _is_protected_ip(a):
            block.exact.add(str(a))
    # Blast-radius guard: private ranges and anything broader than /20 (IPv4) or /48 (IPv6) are ignored.
    for raw in _as_list(doc.get("cidr"))[:10000]:
        if not block.add(raw, 20, 48, True):
            rejected += 1
    rejected_ranges = rejected
    dyn_decoys = {}
    raw_dd = doc.get("dynamic_decoys") or {}
    if isinstance(raw_dd, dict):
        for k, v in list(raw_dd.items())[:256]:
            if not isinstance(k, str) or not k.startswith("/"):
                continue
            if rule_is_too_broad("decoy", k):
                rejected += 1
                continue
            dyn_decoys[k.lower()] = str(v or "env")[:16]
    dyn_prefixes = []
    for p in _as_list(doc.get("dynamic_prefixes"))[:128]:
        if not isinstance(p, str) or not p.startswith("/") or len(p) < 3:
            continue
        if rule_is_too_broad("prefix", p):
            rejected += 1
            continue
        dyn_prefixes.append(p.lower())
    dyn_uas = []
    for u in _as_list(doc.get("dynamic_uas"))[:128]:
        if not isinstance(u, str) or len(u) < 4:
            continue
        if rule_is_too_broad("ua", u):
            rejected += 1
            continue
        dyn_uas.append(u.lower())
    return {
        "block": block,
        "ip": block.exact,
        "email_hash": {str(x).lower() for x in _as_list(doc.get("email_hash"))[:50000]},
        "domain": {str(x).lower() for x in _as_list(doc.get("domain"))[:50000]},
        "dynamic_decoys": dyn_decoys,
        "dynamic_prefixes": tuple(dyn_prefixes),
        "dynamic_uas": tuple(dyn_uas),
        # One printable line only: the notice is embedded in decoy bodies.
        "server_notice": re.sub(r"[^\x20-\x7e]", " ", str(doc.get("server_notice") or ""))[:400].strip(),
        "tailored": _compile_tailored(doc.get("tailored")) if tailored else _TAILORED_NONE,
        "rejected": rejected,
        "rejected_ranges": rejected_ranges,
    }


# ---- Signed policy ---------------------------------------------------------------------------------------------------
# A paired rule server may add two keys to the rules document: `ent` (the plan of the workspace, for display) and
# `policy` (settings for optional features, one section per feature). Both are read only from a response whose
# signature was verified with the pairing secret, whatever `require_signed_lists` says. A policy is data: numbers,
# short strings and fixed choices. Nothing in it is a pattern, a URL or code. Each section is checked in full before
# it is used, and a section that fails any check is dropped as a whole, so the feature it configures stays off.
# There is no option that relaxes these checks.
_POLICY_CAP = "p2"
_USAGE_CAP = "usage1"
_POLICY_MAX_BYTES = 256 * 1024   # the whole policy, as compact JSON
_POLICY_MAX_DEPTH = 8
_POLICY_MAX_NODES = 50_000       # values in one section
_POLICY_MAX_STRING = 4096        # UTF-8 bytes in one string
_POLICY_MAX_INT = 2 ** 53 - 1
_POLICY_KEY_RX = re.compile(r"[A-Za-z0-9_.-]{1,64}")
_POLICY_NAME_RX = re.compile(r"[a-z][a-z0-9_]{0,23}")
# Control characters (C0, DEL, C1), the Unicode line and paragraph separators, the replacement character and lone surrogates.
_POLICY_BAD_CHAR_RX = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\ufffd\ud800-\udfff]")
_POLICY_BAD_TEXT_RX = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u2028\u2029\ufffd\ud800-\udfff]")
_FLEET_MAX = 2000                # addresses shared between the servers of one workspace
_FLEET_PER_SUBNET = 64           # of them in one IPv4 /24 (the same number as the local quarantine)
_FLEET_MAX_TTL_S = 86_400
_REFRESH_MIN_S = 15
_REFRESH_MAX_S = 300
_USAGE_EVERY_S = 300.0
_USAGE_MAX_HOSTS = 64
_OFF_WORDS = ("off", "0", "false", "no")
_HOST_RX = re.compile(r"[a-z0-9.-]+")


def _policy_int(x, lo: int, hi: int):
    """`x` as an int when it is a whole number in [lo, hi], else None. JSON has one number type: 30 and 30.0 are the same value."""
    if isinstance(x, bool):
        return None
    if isinstance(x, float):
        if x != x or x in (float("inf"), float("-inf")) or not x.is_integer():
            return None
        x = int(x)
    if not isinstance(x, int) or x < lo or x > hi:
        return None
    return x


def _policy_shape_fault(root, text: bool = False) -> str:
    """'' when every value in a section is well formed, else a reason code. `text` allows line breaks and tabs in strings."""
    bad = _POLICY_BAD_TEXT_RX if text else _POLICY_BAD_CHAR_RX
    nodes = [0]

    def walk(v, depth: int) -> str:
        nodes[0] += 1
        if nodes[0] > _POLICY_MAX_NODES:
            return "too_many"
        if v is None or isinstance(v, bool):
            return ""
        if isinstance(v, int):
            return "" if -1.7976931348623157e308 <= v <= 1.7976931348623157e308 else "bad_number"
        if isinstance(v, float):
            return "" if v == v and v not in (float("inf"), float("-inf")) else "bad_number"
        if isinstance(v, str):
            if len(v) > _POLICY_MAX_STRING or bad.search(v):
                return "bad_string"
            return "bad_string" if not v.isascii() and len(v.encode("utf-8")) > _POLICY_MAX_STRING else ""
        if not isinstance(v, (list, dict)):
            return "bad_type"
        if depth >= _POLICY_MAX_DEPTH:
            return "too_deep"
        if isinstance(v, list):
            for item in v:
                f = walk(item, depth + 1)
                if f:
                    return f
            return ""
        for k, item in v.items():
            if not isinstance(k, str) or not _POLICY_KEY_RX.fullmatch(k):
                return "bad_key"
            f = walk(item, depth + 1)
            if f:
                return f
        return ""

    return walk(root, 0)


def _check_ent(ent):
    """The `ent` key: which plan the workspace is on. Used for display and for the refresh interval, never to decide
    what a request gets. Returns the cleaned record, or a reason code (a str) when it is malformed."""
    if not isinstance(ent, dict):
        return "bad_type"
    shape = _policy_shape_fault(ent)
    if shape:
        return shape

    def names(items, cap: int) -> list:
        return [x for x in (items[:cap] if isinstance(items, list) else []) if isinstance(x, str) and _POLICY_NAME_RX.fullmatch(x)]

    limits = {}
    raw_limits = ent.get("limits")
    if isinstance(raw_limits, dict):
        for k in list(raw_limits)[:16]:
            n = _policy_int(raw_limits[k], 0, _POLICY_MAX_INT)
            if _POLICY_NAME_RX.fullmatch(k) and n is not None:
                limits[k] = n
    plan = ent.get("plan")
    rs = ent.get("refresh_s")
    refresh = 0
    # Suggested seconds between rule updates, kept within 15 s .. 5 min. 0 = no suggestion.
    if isinstance(rs, (int, float)) and not isinstance(rs, bool) and rs == rs and rs not in (float("inf"), float("-inf")) and rs > 0:
        refresh = max(_REFRESH_MIN_S, min(_REFRESH_MAX_S, int(rs)))
    return {
        "plan": plan if isinstance(plan, str) and _POLICY_NAME_RX.fullmatch(plan) else "",
        "features": names(ent.get("features"), 32),
        "limits": limits,
        "over": names(ent.get("over"), 16),
        "refresh_s": refresh,
    }


def _validate_fleet(sec, now: int) -> dict:
    """The `fleet` section: addresses another server of the same workspace has quarantined, each with the time it ends.
    Single public addresses only: a range, a private or reserved address, a malformed entry, more than _FLEET_MAX
    entries or more than _FLEET_PER_SUBNET in one IPv4 /24 rejects the whole section. Entries that have already ended
    are skipped, and an end time further away than a day is cut to a day. Value: [[address, end_unix_seconds], ...]."""
    if not isinstance(sec, dict):
        return {"reason": "bad_type"}
    if "ttl_s" in sec and _policy_int(sec["ttl_s"], 1, _FLEET_MAX_TTL_S) is None:
        return {"reason": "bad_ttl"}
    q = sec.get("q", [])
    if not isinstance(q, list):
        return {"reason": "bad_type"}
    if len(q) > _FLEET_MAX:
        return {"reason": "too_many"}
    out = []
    seen = set()
    subnets: dict = {}
    for row in q:
        if not isinstance(row, list) or len(row) != 2 or not isinstance(row[0], str):
            return {"reason": "bad_entry"}
        until = _policy_int(row[1], 1, _POLICY_MAX_INT)
        if until is None:
            return {"reason": "bad_entry"}
        raw = row[0]
        # Exactly one address in its canonical spelling: no range, port, zone, brackets or padding.
        if len(raw) > 45 or "%" in raw:
            return {"reason": "bad_entry"}
        try:
            a = ipaddress.ip_address(raw)
        except ValueError:
            return {"reason": "bad_entry"}
        if (a.version == 6 and a.ipv4_mapped) or str(a) != raw:
            return {"reason": "bad_entry"}
        if _is_protected_ip(a):
            return {"reason": "private_address"}
        if raw in seen:
            return {"reason": "bad_entry"}
        seen.add(raw)
        if a.version == 4:
            sub = raw[:raw.rfind(".") + 1]
            n = subnets.get(sub, 0) + 1
            if n > _FLEET_PER_SUBNET:
                return {"reason": "subnet_cap"}
            subnets[sub] = n
        if until <= now:
            continue
        out.append([raw, min(until, now + _FLEET_MAX_TTL_S)])
    return {"value": out}


def _fleet_usage(s):
    n = s._fleet_n["window"]
    s._fleet_n["window"] = 0
    return {"applied": n} if n else None


# ---- Response check (the `dlp` policy section) ----------------------------------------------------------------------
# Looks at the text responses of the application for values that should not leave the server (an API key, a private
# key, a database password) and either counts them ("detect") or replaces them with a made-up value of exactly the
# same length ("swap"). It is off unless the operator switches it on locally (`dlp=` / REDME_SHIELD_DLP), and a
# policy can only lower what the operator chose. What to look for is described by the policy as plain data: a
# literal prefix, a character set from a fixed list, lengths. There are no patterns in a policy; the matchers below
# are fixed, and each reads a response once, left to right, with a hard length limit. (The expressions compiled
# here are built by the engine from literal text, escaped, and from fixed character classes: none of them can
# backtrack for longer than the length limits.) A response is never collected: a piece is passed on as soon as it
# is seen, and only an unfinished candidate at the very end of a piece (at most a few hundred bytes) waits for the
# next one. Any error, an exhausted time budget or binary content passes the response through unchanged.
_DLP_CAP = "dlp1"
_DLP_MODES = ("off", "detect", "swap")
_DLP_MAX_RULES = 64
_DLP_PEM_MAX = 8192          # a private key block longer than this is not looked at
_DLP_URI_SPAN = 256          # bytes read after `scheme://` when looking for a password
_DLP_HOLD_S = 0.1            # an unfinished candidate waits this long for the next piece (ASGI)
_DLP_VAULT_MAX = 64
_DLP_VAULT_MIN_LEN = 20
_DLP_TOKEN_MAX = 512
_DLP_CT_DEFAULT = ("text/", "application/json", "application/xml", "application/x-ndjson")
# A static file is not looked at. What says so is the response: its Content-Type must be the type the extension of
# the path stands for. (Images, fonts, media and archives need no entry: their types are never looked at.)
_DLP_STATIC_RX = re.compile(r"\.(m?js|css|svg)\Z")
_DLP_STATIC_CT_RX = {
    "js": re.compile(r"(?:text|application)/(?:x-)?(?:javascript|ecmascript)\s*(?:;|\Z)"),
    "mjs": re.compile(r"(?:text|application)/(?:x-)?(?:javascript|ecmascript)\s*(?:;|\Z)"),
    "css": re.compile(r"text/css\s*(?:;|\Z)"),
    "svg": re.compile(r"image/svg\+xml\s*(?:;|\Z)"),
}
# Headers that describe the bytes of a body. They are taken off a response in which a value was replaced.
_DLP_VALIDATORS = frozenset(("etag", "content-md5", "digest", "content-digest", "repr-digest"))
_DLP_SHAPE_RX = re.compile(r"(?:/(?:~[0-9]{1,3})?){1,12}")   # what a reported path looks like: `/~7/~5`
_DLP_ID_RX = re.compile(r"[A-Za-z0-9_.-]{1,24}")
_DLP_SCHEME_RX = re.compile(r"[a-z][a-z0-9+.-]{1,15}")
_DLP_CT_RX = re.compile(r"(?:text|application)/[a-z0-9.+*-]{0,60}")
_DLP_PRINT_RX = re.compile(r"[\x21-\x7e]+")
_DLP_PATH_RX = re.compile(r"/[\x21-\x7e]*")
_DLP_SALT_RX = re.compile(r"[A-Za-z0-9_.-]{0,64}")
_DLP_UTF16_RX = re.compile(r"charset=[\"']?(?:utf-?16|utf-?32|ucs)")
_B62 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
_DLP_ALPHABETS = {
    "b64url": (_B62 + "-_").encode(),
    "alnum_dash_us": (_B62 + "-_").encode(),
    "b64": (_B62 + "+/").encode(),
    "b62": _B62.encode(),
    "hex": b"0123456789abcdef",
    "b32upper": b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567",
}
# Extra characters a value of the set may contain although a made-up value never uses them.
_DLP_ALSO = {"b64": b"=", "hex": b"ABCDEF"}
# Prefixes that ordinary text starts with. A rule anchored on one of them (or on a word of them with punctuation
# around it) is refused together with its whole section.
_DLP_BROAD = frozenset((
    "http https ftp ws wss file data mailto tel javascript about blob urn bearer basic token tokens secret secrets password passwd "
    "apikey api_key api-key key keys auth authorization session cookie user users admin test tests null true false undefined function return class "
    "const import export select insert update delete from where error errors message content application text json html xml doctype script style "
    "width height color title name value type www com charset utf-8 static assets public private default index http: https: data: text/ id uuid "
    "href src link meta body head div span form input button label table image img video audio font the and for with this that "
    # names of fields and path parts that the answers of a login or an API carry
    "access_token refresh_token id_token token_type expires_in expires_at csrf csrftoken csrf_token xsrf xsrf_token sessionid session_id sid jwt "
    "nonce state code scope email username login logout account accounts profile phone address client_id client_secret redirect_uri grant_type "
    "api_secret secret_key access_key private_key public_key signature hash result results status success item items list page next cursor total "
    "count created_at updated_at timestamp description url uri path version api api/v1 api/v2 api/v3 v1 v2 v3 rest graphql oauth oauth2 callback "
    "redirect").split(" "))
# What one response may cost at most, whatever a policy says: name -> lowest, fixed maximum, value in force when the
# operator names none (`dlp_limits`). A policy can lower a limit, never raise it.
_DLP_LIMITS = {
    "budget_us": (100, 10000, 2000),        # processor time spent on one response, in microseconds
    "max_scan": (1024, 4194304, 1048576),   # bytes of one response that are looked at
}
# The kinds of content a policy may name. An entry of a policy outside them is left out; the operator can add kinds
# locally (`dlp_content_types`).
_DLP_CT_MAY = ("text/", "application/json", "application/xml", "application/x-ndjson", "application/ld+json", "application/problem+json",
               "application/yaml", "application/x-yaml", "application/xhtml+xml")
_DLP_BROAD_SCHEMES = frozenset("http https ftp ftps ws wss file data mailto tel javascript about blob urn chrome git ssh".split(" "))


def _dlp_table(chars: bytes) -> bytes:
    t = bytearray(256)
    for c in chars:
        t[c] = 1
    return bytes(t)


_DLP_SETS = {k: _dlp_table(v + _DLP_ALSO.get(k, b"")) for k, v in _DLP_ALPHABETS.items()}
_DLP_RUNS = {k: re.compile(b"[" + re.escape(v + _DLP_ALSO.get(k, b"")) + b"]*") for k, v in _DLP_ALPHABETS.items()}
_DLP_ALNUM = _dlp_table(_B62.encode())
_DLP_B64 = _dlp_table(_DLP_ALPHABETS["b64"])
# Bytes before a digit that rule out a card number: letters, digits and . - _ / = + # % & (a decimal, an identifier, a path, a query).
_DLP_NOT_BEFORE_CARD = bytes(1 if (c >= 128 or chr(c) in _B62 + ".-_/=+#%&") else 0 for c in range(256))


def _dlp_run_rx(table: bytes):
    """The longest run of bytes of a table, from where a search starts (it may be empty)."""
    return re.compile(b"[" + re.escape(bytes(c for c in range(256) if table[c])) + b"]*")


# Bytes a value can go on with after a piece of it was let go (see _DlpEngine.release). A prefixed value goes on in
# the characters its rule names (the rule's own set); a key block has rules of its own (_dlp_pem_go).
_DLP_GOES_ON = _dlp_run_rx(bytes(1 if 33 <= c < 127 and chr(c) not in "\"'<>\\`@,;&(){}[]" else 0 for c in range(256)))
_DLP_PEM_LINE = 24
_DLP_PEM_SHORT = 64     # the shortest body of a key block that is looked at (and then only a whole structure)


def _dlp_key_whole(body: bytes) -> bool:
    """Whether a base64 body (its characters only) is a whole private key in the common wrapping (PKCS#8): its first
    eight characters say "a structure of exactly this many bytes, version 0 or 1, then the name of an algorithm"
    (version 1 is the same wrapping with room for the public key)."""
    head = base64.b64decode(body[:8])
    return head[0] == 0x30 and head[1] < 0x80 and head[1] + 2 == len(body) * 3 // 4 and head[2:] in (b"\x02\x01\x00\x30", b"\x02\x01\x01\x30")
_DLP_PEM_OPEN = 80
_DLP_PEM_WAIT = 120
_DLP_DIGIT_RX = re.compile(rb"[0-9]")
_DLP_PORT_RX = re.compile(rb"[0-9]{1,5}[^A-Za-z0-9]")
_DLP_B64_RUN_RX = re.compile(rb"[A-Za-z0-9+/]*")
# The @ that ends the user name and password of an address: one with a host after it (a name, or an address in
# brackets) and then the end of the address, a port, or the next host of a list.
_DLP_URI_AT_RX = re.compile(rb"@(?:\[[^\]@]{0,48}\]|[A-Za-z0-9._-]+)(?:\Z|[,;]|:[0-9]{1,5}(?![A-Za-z0-9@]))")
_DLP_LETTER_RX = re.compile(rb"[A-Za-z]")
_DLP_LOWER_RX = re.compile(rb"[a-z]")
_DLP_UPPER_RX = re.compile(rb"[A-Z]")
_DLP_OTHER_RX = re.compile(rb"[^A-Za-z0-9]")
_DLP_URI_RUN_RX = re.compile(rb"[^\x00-\x20\x7f-\xff\"'<>\\`/?#]*")
_DLP_LABEL_RX = re.compile(rb"[A-Z ]*")
_DLP_PEM_PART_RX = re.compile(rb"[A-Za-z0-9+/=\n\r\\ \-]*")
_DLP_ESC_RX = re.compile(rb"\\.?", re.S)
_DLP_BINARY_CLASS = rb"\x00-\x08\x0b\x0e-\x1a\x1c-\x1f\xc0\xc1\xf5-\xff"
# Every byte as its kind: d a digit, s a space or hyphen, b a byte that text never holds, x anything else. A piece is
# translated once; a card number can only start where thirteen digits, or four digits, a separator and four digits,
# stand in a row.
_DLP_KIND = bytes(98 if (c < 32 and c not in (9, 10, 12, 13, 27)) or c in (0xC0, 0xC1) or c >= 0xF5 else 100 if 48 <= c <= 57 else 115 if c in (32, 45) else 120 for c in range(256))
_DLP_CARD_SHAPES = (b"d" * 13, b"ddddsdddd")
_DLP_STAR = 42


def dlp_anchor_is_too_broad(anchor: str) -> bool:
    """True when a literal prefix is too common in ordinary text to anchor a response rule on."""
    a = str(anchor)
    if len(a) < 4 or len(a) > 32 or not _DLP_PRINT_RX.fullmatch(a):
        return True
    # A quote, a colon, a slash, a bracket, an equals sign: the prefix is shaped like a field name, a path or markup,
    # not like the start of a value.
    if not re.fullmatch(r"[A-Za-z0-9_.+-]+", a):
        return True
    if re.fullmatch(r"[a-z0-9]+", a) and len(a) < 6:
        return True
    if len(re.findall(r"[A-Za-z0-9]", a)) < 3:
        return True
    if len(set(a)) == 1 or a.isdigit():
        return True
    if a.startswith("eyJ"):  # the start of every signed web token: never matched by shape
        return True
    low = a.lower()
    core = re.sub(r"^[^a-z0-9]+|[^a-z0-9]+$", "", low)
    return low in _DLP_BROAD or core in _DLP_BROAD


def _validate_dlp(sec, now: int = 0) -> dict:
    """The `dlp` section. Returns {"value": cleaned section} or {"reason": code}. A rule of a kind, action, character
    set or scheme this release does not know is left out (so later releases can add some); anything malformed, too
    many rules, a prefix that ordinary text starts with or a length outside the limits rejects the whole section."""
    if not isinstance(sec, dict):
        return {"reason": "bad_type"}
    mode = sec.get("mode")
    if not isinstance(mode, str) or mode not in _DLP_MODES:
        return {"reason": "bad_mode"}
    out: dict = {"mode": mode, "ct": list(_DLP_CT_DEFAULT), "max_scan": 1048576, "budget_us": 2000, "skip": [], "salt": "", "rules": [], "dropped": 0}
    if "ct" in sec:
        ct = sec["ct"]
        if not isinstance(ct, list) or len(ct) > 16 or any(not isinstance(x, str) or not _DLP_CT_RX.fullmatch(x) for x in ct):
            return {"reason": "bad_ct"}
        out["ct"] = list(ct)
    if "max_scan" in sec:
        v = _policy_int(sec["max_scan"], 1024, 16777216)
        if v is None:
            return {"reason": "bad_limit"}
        out["max_scan"] = v
    if "budget_us" in sec:
        v = _policy_int(sec["budget_us"], 100, 50000)
        if v is None:
            return {"reason": "bad_limit"}
        out["budget_us"] = v
    if "skip_prefixes" in sec:
        sp = sec["skip_prefixes"]
        if not isinstance(sp, list) or len(sp) > 32 or any(not isinstance(x, str) or len(x) > 128 or not _DLP_PATH_RX.fullmatch(x) for x in sp):
            return {"reason": "bad_prefix"}
        out["skip"] = [x.lower() for x in sp]
    if "salt" in sec:
        if not isinstance(sec["salt"], str) or not _DLP_SALT_RX.fullmatch(sec["salt"]):
            return {"reason": "bad_salt"}
        out["salt"] = sec["salt"]
    rules = sec.get("rules", [])
    if not isinstance(rules, list):
        return {"reason": "bad_type"}
    if len(rules) > _DLP_MAX_RULES:
        return {"reason": "too_many"}
    ids: set = set()
    anchors: set = set()
    single: set = set()
    for r in rules:
        if not isinstance(r, dict) or not isinstance(r.get("id"), str) or not _DLP_ID_RX.fullmatch(r["id"]) or not isinstance(r.get("kind"), str) or not isinstance(r.get("act"), str):
            return {"reason": "bad_rule"}
        if "class" in r and (not isinstance(r["class"], str) or not _POLICY_NAME_RX.fullmatch(r["class"])):
            return {"reason": "bad_rule"}
        if r["id"] in ids:
            return {"reason": "dup_id"}
        ids.add(r["id"])
        kind, act = r["kind"], r["act"]
        rule: dict = {"id": r["id"], "kind": kind, "cls": r.get("class") or "secret", "act": act}
        known = act in ("detect", "swap", "mask")
        if kind in ("prefix_token", "fixed_token"):
            anchor, charset = r.get("anchor"), r.get("charset")
            if not isinstance(anchor, str) or not isinstance(charset, str):
                return {"reason": "bad_rule"}
            if len(anchor) < 4 or len(anchor) > 32 or not _DLP_PRINT_RX.fullmatch(anchor):
                return {"reason": "bad_anchor"}
            if dlp_anchor_is_too_broad(anchor):
                return {"reason": "broad_anchor"}
            # Lengths count the whole value, prefix included, and leave at least 8 characters after the prefix.
            lo = _policy_int(r.get("len" if kind == "fixed_token" else "min"), 16, _DLP_TOKEN_MAX)
            hi = None if lo is None else _policy_int(r.get("len" if kind == "fixed_token" else "max"), lo, _DLP_TOKEN_MAX)
            if lo is None or hi is None or lo < len(anchor) + 8:
                return {"reason": "bad_length"}
            if anchor in anchors:
                return {"reason": "dup_anchor"}
            anchors.add(anchor)
            if not known or charset not in _DLP_ALPHABETS:
                out["dropped"] += 1
                continue
            rule.update(anchor=anchor, charset=charset, min=lo, max=hi)
        elif kind == "uri_password":
            schemes = r.get("schemes")
            if not isinstance(schemes, list) or len(schemes) < 1 or len(schemes) > 16:
                return {"reason": "bad_rule"}
            for sc in schemes:
                if not isinstance(sc, str) or not _DLP_SCHEME_RX.fullmatch(sc):
                    return {"reason": "bad_rule"}
                if sc in _DLP_BROAD_SCHEMES:
                    return {"reason": "broad_anchor"}
                if sc + "://" in anchors:
                    return {"reason": "dup_anchor"}
                anchors.add(sc + "://")
            if not known:
                out["dropped"] += 1
                continue
            rule["schemes"] = list(schemes)
        elif kind in ("pem_block", "luhn_card", "vault"):
            if kind in single:
                return {"reason": "dup_rule"}
            single.add(kind)
            if not known:
                out["dropped"] += 1
                continue
            if kind == "luhn_card" and act == "swap":  # a card number is only ever counted or masked
                rule["act"] = "mask"
        else:
            # `checksum_id` (no scheme implemented in this release) and kinds added later.
            out["dropped"] += 1
            continue
        out["rules"].append(rule)
    return {"value": out}


# A named variable is still left out when its name says the value is public or is not a secret at all (a publishable
# or site key, a client id, a name, a path, an address), or when the value starts like a publishable key.
_DLP_ENV_NOT_RX = re.compile(r"PUBLIC|PUBLISHABLE|SITE_?KEY|ANON|CLIENT_?ID|^(?:VITE|REACT_APP|GATSBY)_|(?:^|_)(?:ID|NAME|REALM|PATH|URL)(?:_|$)", re.I)
_DLP_ENV_NAME_RX = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
_DLP_ENV_SECRETISH_RX = re.compile(r"KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL", re.I)


def _dlp_env_names(v) -> tuple:
    """`dlp_env` / REDME_SHIELD_DLP_ENV: the names of the variables, never "all of them". Returns (names, all)."""
    items = list(v) if isinstance(v, (list, tuple)) else [x.strip() for x in v.split(",") if x.strip()] if isinstance(v, str) else []
    everything = v is True or (len(items) == 1 and str(items[0]).lower() in ("1", "true", "on", "yes", "all", "*"))
    if everything:
        return (), True
    return tuple(dict.fromkeys(x for x in items if isinstance(x, str) and _DLP_ENV_NAME_RX.fullmatch(x)))[:_DLP_VAULT_MAX], False


class _DlpVault:
    """Values taken from the process environment for the `vault` rule. Nothing that prints, serialises or reports an
    engine shows them. `names`: the variables the operator named. `extra`: the engine's own secrets."""

    __slots__ = ("_v", "size", "refused")

    def __init__(self, env, extra=(), names=()):
        self.refused = 0
        found: list = []
        seen: set = set()

        def take(v) -> None:
            s = str(v or "")
            if len(s) < _DLP_VAULT_MIN_LEN or len(s) > _DLP_TOKEN_MAX or s in seen or len(found) >= _DLP_VAULT_MAX:
                return
            if not _DLP_PRINT_RX.fullmatch(s) or s[0] in "/.~" or "://" in s or len(set(s)) < 10:
                return
            seen.add(s)
            found.append(s.encode("latin1"))

        for v in extra:
            take(v)
        for name in sorted(names):
            value = env.get(name)
            if value is None or value == "":
                continue
            if _DLP_ENV_NOT_RX.search(name) or str(value).startswith("pk_"):
                self.refused += 1
                continue
            take(value)
        self._v = tuple(found)
        self.size = len(found)

    def __repr__(self) -> str:
        return "[vault]"

    __str__ = __repr__

    def __reduce__(self):
        raise TypeError("not serialisable")


class _DlpEnt:
    __slots__ = ("a", "type", "rule", "set", "run", "mixed", "canary", "alpha")

    def __init__(self, a: bytes, typ: str, rule: dict, charset: str = ""):
        self.a = a
        self.type = typ
        self.rule = rule
        self.set = _DLP_SETS.get(charset)
        self.run = _DLP_RUNS.get(charset)
        self.mixed = charset not in ("hex", "b32upper")
        self.canary = charset in ("b64url", "alnum_dash_us")
        self.alpha = _DLP_ALPHABETS.get(charset, b"")

    def __repr__(self) -> str:
        return f"[{self.type} rule]"

    def __reduce__(self):
        raise TypeError("not serialisable")


_DLP_CARD_ENT = _DlpEnt(b"", "card", None)   # what is held when the candidate is a card number (it has no entry of its own)


class _DlpCont:
    """What a value that was let go before it was whole needs from the piece that follows (see _DlpEngine.release)."""

    __slots__ = ("rule", "ok", "alpha", "mask", "len", "min", "left", "rest", "at", "esc", "pem", "ln", "skip", "pad", "clear", "wait_at", "stop", "last")

    def __init__(self, rule: dict, ok, alpha: bytes, mask: bool, length: int, least: int, left: int, rest=None, esc: bool = False):
        self.rule = rule
        self.ok = ok            # the bytes the value can go on with (a compiled run)
        self.alpha = alpha
        self.mask = mask
        self.len = length       # bytes of the value that were let go, and then replaced
        self.min = least        # the shortest value of the rule (prefix and fixed rules)
        self.left = left        # bytes that may still be replaced
        self.rest = rest        # a value the operator named is known: the value itself, of which `at` bytes have gone out
        self.at = length
        self.esc = esc          # the last byte that went out was a backslash: the byte after it stays
        # a key block (see _dlp_pem_go)
        self.pem = False
        self.ln = 0             # characters of the line being read that earlier pieces held
        self.skip = False       # the line being read began to go out as written: the rest of it does too
        self.pad = False        # padding was read on this line
        self.clear = False      # the line being read began to go out as written before it counted as key material
        self.wait_at = -1       # where a line that has only just begun starts: it waits for the next piece
        self.stop = False
        self.last = False       # what waits is a short line that has ended


def _dlp_pem_go(ct: "_DlpCont", buf, frm: int, lim: int, final: bool, ranges: list, dry: bool = False, let_go: bool = False) -> int:
    """Key material that follows a first part that went out (see _DlpEngine.release). Only lines of base64 characters
    are replaced, and a line counts only when its end has been seen: a line end (CR, LF, or the two characters \\n, \\r
    of a key inside a JSON string). A line shorter than _DLP_PEM_LINE characters counts only as the last one, with the
    END line after it. A space, a hyphen, a dot or any other character ends the continuation, and the line it stands
    on stays as written: the sentence after an example key, an example cut short, and the END line are not key
    material. A line whose end is not in the piece waits for the next piece (`ct.wait_at`; `ct.last` when it is a
    short line that has ended), unless it is longer than any line of a key block (_DLP_PEM_OPEN): then it is replaced
    as it comes. `dry` reads bytes that have gone out already: nothing waits. `let_go` reads what waited when the wait
    has ended: a line of which _DLP_PEM_LINE characters have been read is replaced as far as it has come; a shorter
    start of a line, and more of a line that began as written (`ct.clear`), goes out as written, and the rest of
    that line with it. Positions of the bytes to replace are
    added to `ranges` in pairs. Returns how many bytes of `buf` were read as key material; `ct.stop` says that the
    continuation is over."""
    ln, skip, esc, pad = ct.ln, ct.skip, ct.esc, ct.pad
    rs = -1        # where the line being read starts in this piece, -1 when nothing of it has been read
    cnt = 0
    ss = se = -1   # a short line that has ended, and where it ended
    stop_at = -1
    ct.wait_at = -1
    ct.stop = False
    ct.last = False
    b64 = _DLP_B64
    j = frm
    while j < lim:
        b = buf[j]
        end = -1   # this byte ends a line: where the line's characters end
        if esc:
            esc = False
            if b == 110 or b == 114:
                end = j - 1 if j > frm else frm
            elif b == 47 and not pad and ss < 0:
                if rs < 0:
                    rs = j - 1 if j > frm else j + 1
                cnt += 1
                j += 1
                continue
            else:
                stop_at = j - 1 if j > frm else frm
                break
        elif b == 92:
            esc = True
            j += 1
            continue
        elif b == 10 or b == 13:
            end = j
        if end >= 0:
            if rs >= 0 and not skip:
                if ln + cnt >= _DLP_PEM_LINE:
                    ranges.append(rs)
                    ranges.append(end)
                else:
                    ss, se = rs, end
            rs = -1
            cnt = 0
            ln = 0
            skip = False
            pad = False
            ct.clear = False
            j += 1
            continue
        if ss >= 0:
            # after a short line only the END line can follow
            if b == 45:
                ranges.append(ss)
                ranges.append(se)
                ss = -1
            stop_at = j
            break
        if b64[b] and not pad:
            if rs < 0:
                rs = j
            cnt += 1
            j += 1
            continue
        if b == 61:
            if rs < 0:
                rs = j
            pad = True
            j += 1
            continue
        stop_at = j
        break
    if stop_at >= 0:
        # not key material: the line stays as written, and the rules look at it again
        ct.stop = True
        if 0 <= rs < stop_at:
            stop_at = rs
        return ss if 0 <= ss < stop_at else stop_at
    if lim < len(buf):
        # the longest key that is followed has been read
        ct.stop = True
        return min(rs, lim) if rs >= 0 and not skip else lim
    if rs >= 0 and not skip and not dry:
        if (not ct.clear and ln + cnt >= _DLP_PEM_LINE) if let_go else ln + cnt >= _DLP_PEM_OPEN:
            ranges.append(rs)
            ranges.append(lim - 1 if esc else lim)
        elif let_go:
            skip = True
        elif not final:
            ct.wait_at = rs if rs < lim else lim
            esc = False
            pad = False
            cnt = 0
    elif ss >= 0 and not final and not let_go:
        ct.wait_at = ss
        ct.last = True
        esc = False
    # What waits is never more than a line and a half: beyond that it is not a line of a key block.
    if ct.wait_at >= 0 and lim - ct.wait_at > _DLP_PEM_WAIT:
        at = ct.wait_at
        ct.wait_at = -1
        ct.stop = True
        return at
    if dry:
        ct.clear = ln + cnt > 0   # the line that was being written when the wait ended began as written
    ct.ln = ln + cnt
    ct.skip = skip
    ct.esc = esc
    ct.pad = pad
    return ct.wait_at if ct.wait_at >= 0 else lim


class _DlpState:
    __slots__ = ("ip", "clock", "carry", "held", "cont", "tail", "scanned", "spent", "done", "changed", "found", "partial", "why", "counted", "m")

    def __init__(self, ip: str, clock):
        self.ip = ip
        self.clock = clock
        self.carry = b""
        self.held = None              # the entry whose candidate is the carry
        self.cont = None              # a value that went out in part: what follows of it is replaced
        self.tail = b"\x00\x00\x00\x00"   # the last four bytes passed on (context for the checks at the start of a piece)
        self.scanned = 0
        self.spent = 0.0
        self.done = False
        self.changed = False
        self.found: dict | None = None
        self.partial = 0
        self.why = ""
        self.counted = False
        self.m = (0, 0, 0)            # the span of the last hit, and where to go on


_DLP_NO, _DLP_NEED, _DLP_HIT = 0, 1, 2


class _DlpEngine:
    """A policy section made ready for use."""

    __slots__ = ("mode", "swap", "ct", "max_scan", "budget_s", "skip", "rules", "_salt", "_key", "_pfx_u", "_canary_in", "_mint", "_by_first",
                 "_pairs", "_luhn", "_literals", "_first_rx", "_maxlen", "_fill", "skipped")

    def __init__(self, value: dict, mode: str, key: bytes, pfx_u: str, canary_in, mint, vault=None, allow=(), limits=None, ct_may=_DLP_CT_MAY, env_swap=False):
        self.mode = mode
        self.swap = mode == "swap"
        self.skipped = None
        # The lower of what the policy says and what is allowed here; a kind of content outside the allowed ones is left out.
        lim = limits or {k: v[2] for k, v in _DLP_LIMITS.items()}
        self.ct = tuple(x for x in value["ct"] if x.startswith(tuple(ct_may)))
        self.max_scan = min(value["max_scan"], lim["max_scan"])
        self.budget_s = min(value["budget_us"], lim["budget_us"]) / 1e6
        self.skip = tuple(dict.fromkeys(list(value["skip"]) + list(allow)))
        self.rules = len(value["rules"])
        self._salt = value["salt"]
        self._key = key
        self._pfx_u = pfx_u.encode()
        self._canary_in = canary_in
        self._mint = mint
        self._luhn = None
        self._fill: dict = {}
        exact: list = []
        anchored: list = []
        for r in value["rules"]:
            k = r["kind"]
            if k == "vault":
                if vault is not None:
                    # An environment value is counted; it is replaced only where the operator asked for that as well.
                    vr = r if env_swap else dict(r, act="detect")
                    exact.extend(_DlpEnt(v, "vault", vr) for v in vault._v)
            elif k in ("prefix_token", "fixed_token"):
                anchored.append(_DlpEnt(r["anchor"].encode(), "fixed" if k == "fixed_token" else "prefix", r, r["charset"]))
            elif k == "uri_password":
                anchored.extend(_DlpEnt((sc + "://").encode(), "uri", r) for sc in r["schemes"])
            elif k == "pem_block":
                anchored.append(_DlpEnt(b"-----BEGIN ", "pem", r))
            elif k == "luhn_card":
                self._luhn = r
        # Exact values first, then the longest prefix first; the order rules were given in breaks ties.
        anchored.sort(key=lambda e: -len(e.a))
        ents = exact + anchored
        by_first: list = [None] * 256
        for e in ents:
            if by_first[e.a[0]] is None:
                by_first[e.a[0]] = []
            by_first[e.a[0]].append(e)
        self._by_first = by_first
        self._pairs = frozenset(e.a[:2] for e in ents)
        # How far from the end of a piece a candidate can start and still be unfinished there.
        self._maxlen = max([len(e.a) for e in ents] + [4] + ([40] if self._luhn is not None else []))
        self._literals = tuple(sorted({e.a for e in ents}))
        firsts = bytes(sorted({e.a[0] for e in ents}))
        self._first_rx = re.compile(b"[" + re.escape(firsts) + (b"2-6" if self._luhn is not None else b"") + _DLP_BINARY_CLASS + b"]")

    def __repr__(self) -> str:
        return f"[dlp {self.mode}, {self.rules} rule(s)]"

    __str__ = __repr__

    def __reduce__(self):
        raise TypeError("not serialisable")

    def begin(self, ip: str, clock=time.perf_counter) -> _DlpState:
        return _DlpState(ip, clock)

    def _filler(self, rule: dict, n: int, alpha: bytes) -> bytes:
        """Deterministic for (salt, rule, length); the value being replaced is never an input."""
        k = (rule["id"], n, len(alpha))
        out = self._fill.get(k)
        if out is not None:
            return out
        buf = bytearray()
        ctr = 0
        m = len(alpha)
        while len(buf) < n:
            blk = hmac.new(self._key, f"{self._salt}|{rule['id']}|{n}|{ctr}".encode(), hashlib.sha256).digest()
            buf.extend(alpha[b % m] for b in blk)
            ctr += 1
        out = bytes(buf[:n])
        if len(self._fill) >= 256:
            self._fill.clear()
        self._fill[k] = out
        return out

    @staticmethod
    def _back(st: _DlpState, buf, i: int, k: int) -> int:
        """Byte `k` places before position i (k >= 1), 0 when there is none."""
        p = i - k
        if p >= 0:
            return buf[p]
        return st.tail[4 + p] if p >= -4 else 0

    @staticmethod
    def _anchor(buf, i: int, n: int, final: bool, a: bytes) -> int:
        have = n - i
        if have < len(a):
            if buf[i:n] != a[:have]:
                return _DLP_NO
            return _DLP_NO if final else _DLP_NEED
        return _DLP_HIT if buf.startswith(a, i) else _DLP_NO

    def _token(self, st, buf, i: int, n: int, final: bool, ent: _DlpEnt) -> int:
        r = self._anchor(buf, i, n, final, ent.a)
        if r != _DLP_HIT:
            return r
        p = self._back(st, buf, i, 1)
        if _DLP_ALNUM[p] or ent.set[p]:
            return _DLP_NO
        rule = ent.rule
        limit = i + rule["max"]
        j0 = i + len(ent.a)
        j = ent.run.match(buf, j0, min(n, limit + 1)).end()
        if j > limit:
            return _DLP_NO           # longer than any value of this rule
        if j == n and not final:
            return _DLP_NEED
        if j - i < rule["min"]:
            return _DLP_NO
        # A real key mixes letters and digits; a word or an identifier made of letters only is not one.
        if ent.mixed and not (_DLP_DIGIT_RX.search(buf, j0, j) and _DLP_LETTER_RX.search(buf, j0, j)):
            return _DLP_NO
        st.m = (i, j, j)
        return _DLP_HIT

    def _uri(self, st, buf, i: int, n: int, final: bool, ent: _DlpEnt) -> int:
        r = self._anchor(buf, i, n, final, ent.a)
        if r != _DLP_HIT:
            return r
        p = self._back(st, buf, i, 1)
        if _DLP_ALNUM[p] or p in (43, 45, 46):
            return _DLP_NO
        s = i + len(ent.a)
        j = _DLP_URI_RUN_RX.match(buf, s, min(n, s + _DLP_URI_SPAN)).end()
        if j == n and j - s < _DLP_URI_SPAN and not final:
            return _DLP_NEED
        colon = buf.find(b":", s, j)
        last = buf.rfind(b"@", s, j)
        if last < 0 or colon < 0 or colon > last:
            return _DLP_NO
        # The password ends at the @ that has a host after it. In a list of hosts a later @ belongs to another host,
        # so the first such @ is tried first; a password can hold an @ itself, so the last @ is tried after it.
        m = _DLP_URI_AT_RX.search(buf, colon + 1, j)
        at = m.start() if m is not None else -1
        if at >= 0 and at != last and not self._password(buf, colon, at, j, _DLP_URI_SPAN):
            at = -1
        if at < 0:
            at = last
            if not self._password(buf, colon, at, j, 128):
                return _DLP_NO
        elif at == last and not self._password(buf, colon, at, j, _DLP_URI_SPAN):
            return _DLP_NO
        st.m = (colon + 1, at, at)
        return _DLP_HIT

    @staticmethod
    def _password(buf, colon: int, at: int, j: int, most: int) -> bool:
        """Whether the bytes between `colon` and `at` read like a password: 8 to `most` bytes, no placeholder, no plain
        word, and something after the @."""
        ln = at - colon - 1
        if at + 1 >= j or ln < 8 or ln > most:
            return False
        if buf[colon + 1] in (36, 123, 37, 91, 42, 40):   # a placeholder: $VAR {x} %s [x] *** (x)
            return False
        # so long, it may be a list of hosts with a user name at its end: a port is one to five digits and then
        # anything but a letter or a digit
        if ln > 128 and _DLP_PORT_RX.match(buf, colon + 1, at + 1):
            return False
        if ln < 16:
            classes = ((1 if _DLP_LOWER_RX.search(buf, colon + 1, at) else 0) | (2 if _DLP_UPPER_RX.search(buf, colon + 1, at) else 0)
                       | (4 if _DLP_DIGIT_RX.search(buf, colon + 1, at) else 0) | (8 if _DLP_OTHER_RX.search(buf, colon + 1, at) else 0))
            if classes in (1, 2, 4, 8):                   # a plain word
                return False
        return True

    def _pem(self, st, buf, i: int, n: int, final: bool, ent: _DlpEnt) -> int:
        r = self._anchor(buf, i, n, final, ent.a)
        if r != _DLP_HIT:
            return r
        j0 = i + 11
        j = _DLP_LABEL_RX.match(buf, j0, min(n, j0 + 49)).end()
        if j == n:
            return _DLP_NO if final else _DLP_NEED
        if buf[j] != 45 or j - j0 < 11 or j - j0 > 48:
            return _DLP_NO
        if buf[j - 11:j] != b"PRIVATE KEY":
            return _DLP_NO
        for k in range(5):
            if j + k >= n:
                return _DLP_NO if final else _DLP_NEED
            if buf[j + k] != 45:
                return _DLP_NO
        body = j + 5
        cap = i + _DLP_PEM_MAX
        # The end is looked for within the longest block that is looked at, never to the end of the piece.
        e = buf.find(b"-----END ", body, min(n, cap + 9))
        if e < 0 or e + 9 > cap:
            if e < 0 and n < cap and not final:
                # Not complete yet. Give up early when what has arrived cannot be the body of a key.
                return _DLP_NEED if _DLP_PEM_PART_RX.match(buf, body, n).end() == n else _DLP_NO
            return _DLP_NO
        plain = _DLP_ESC_RX.sub(b"", bytes(buf[body:e]))   # without escaped line breaks (a key inside a JSON string)
        rest = plain.translate(None, b"=\n\r ")
        if rest.translate(None, _DLP_ALPHABETS["b64"]):
            return _DLP_NO
        # A body of 100 characters or more is a key. A shorter one (the keys of the short curves: 64 characters) is
        # one only when it is a whole key: see _dlp_key_whole.
        if len(rest) < 100 and not (len(rest) >= _DLP_PEM_SHORT and _dlp_key_whole(rest)):
            return _DLP_NO
        st.m = (body, e, e)
        return _DLP_HIT

    def _vault(self, st, buf, i: int, n: int, final: bool, ent: _DlpEnt) -> int:
        r = self._anchor(buf, i, n, final, ent.a)
        if r == _DLP_HIT:
            st.m = (i, i + len(ent.a), i + len(ent.a))
        return r

    def _card(self, st, buf, i: int, n: int, final: bool) -> int:
        """A payment card number: 13 to 19 digits, alone or in groups divided by single spaces or hyphens, that passes
        the check-digit test. A bare number in JSON (an id, a timestamp) is not looked at."""
        first = buf[i]
        if first < 50 or first > 54 or _DLP_NOT_BEFORE_CARD[self._back(st, buf, i, 1)]:
            return _DLP_NO
        j = i
        ds: list = []
        sizes: list = []
        sep_ch = 0
        group = 0
        groups_ok = True
        same = True
        stop = min(n, i + 40)
        while j < stop:
            b = buf[j]
            if 48 <= b <= 57:
                if len(ds) >= 20:
                    return _DLP_NO
                ds.append(b - 48)
                if b != first:
                    same = False
                group += 1
            elif b == 32 or b == 45:
                if j + 1 >= n:
                    if not final:
                        return _DLP_NEED
                    break
                nb = buf[j + 1]
                if not 48 <= nb <= 57:
                    break
                if sep_ch and sep_ch != b:
                    groups_ok = False
                sep_ch = b
                sizes.append(group)
                group = 0
            else:
                break
            j += 1
        if j == n and not final:
            return _DLP_NEED
        if j == i + 40 and j < n:
            return _DLP_NO
        if j < n:
            b = buf[j]
            if _DLP_ALNUM[b] or b == 95 or b >= 128:
                return _DLP_NO
        digits = len(ds)
        if digits < 13 or digits > 19 or same:
            return _DLP_NO
        if sizes:
            sizes.append(group)
            if not groups_ok or len(sizes) > 5:
                return _DLP_NO
            fours = all(x == 4 for x in sizes[:-1]) and 1 <= sizes[-1] <= 4
            amex = len(sizes) == 3 and sizes[0] == 4 and sizes[1] == 6 and sizes[2] in (4, 5)
            if not (fours or amex):
                return _DLP_NO
        else:
            # No separators: a number right after `:`, `,` or `[` is a JSON number, not text.
            q = 0
            for k in range(1, 5):
                q = self._back(st, buf, i, k)
                if q not in (32, 9, 10, 13):
                    break
            if q in (58, 44, 91):
                return _DLP_NO
        total = 0
        dbl = False
        for d in reversed(ds):
            if dbl:
                d *= 2
                if d > 9:
                    d -= 9
            total += d
            dbl = not dbl
        if total % 10:
            return _DLP_NO
        st.m = (i, j, j)
        return _DLP_HIT

    def _replacement(self, st, buf, ent, rule: dict, s: int, e: int):
        """(made-up bytes or None when the value is only counted, what was done)."""
        act = rule["act"] if self.swap else "detect"
        if act == "detect":
            return None, "detect"
        n = e - s
        typ = ent.type if ent is not None else "card"
        rep = bytearray(buf[s:e])
        if typ == "card":
            total = sum(1 for b in rep if 48 <= b <= 57)
            seen = 0
            for k in range(n):
                if 48 <= rep[k] <= 57:
                    if 6 <= seen < total - 4:
                        rep[k] = _DLP_STAR
                    seen += 1
            return rep, "mask"
        if typ == "pem":
            fill = None if act == "mask" else self._filler(rule, n, _DLP_ALPHABETS["b64"])
            k = 0
            while k < n:
                if rep[k] == 92:
                    k += 2
                    continue
                if _DLP_B64[rep[k]]:
                    rep[k] = fill[k] if fill is not None else _DLP_STAR
                k += 1
            return rep, ("mask" if act == "mask" else "untracked")
        head = len(ent.a) if typ in ("prefix", "fixed") else 0
        body = n - head
        if act == "mask":
            keep = 4 if head else 0
            for k in range(head, n - keep):
                rep[k] = _DLP_STAR
            return rep, "mask"
        alpha = ent.alpha if head else _DLP_ALPHABETS["b62"]
        if body >= 37 and (ent.canary if head else True):
            canary = self._mint(st.ip).encode("latin1")
            if len(canary) != 37:
                return None, "detect"
            rep[head:head + 37] = canary
            rep[head + 37:] = self._filler(rule, body - 37, alpha)
            return rep, "swap"
        rep[head:] = self._filler(rule, body, alpha)
        return rep, "untracked"

    def _candidates(self, buf, lo: int, hi: int, lim: int) -> list:
        """Positions in [lo, hi) where something may start, in order: a whole prefix, the shape of a card number, or a
        byte that text never holds (nothing after the first of those)."""
        found: set = set()
        kinds = bytes(buf[lo:lim]).translate(_DLP_KIND)
        b = kinds.find(b"b")
        if 0 <= b < hi - lo:
            hi = lo + b + 1
            found.add(lo + b)
        find = buf.find
        for a in self._literals:
            j = find(a, lo, lim)
            while 0 <= j < hi:
                found.add(j)
                j = find(a, j + 1, lim)
        if self._luhn is not None:
            for shape in _DLP_CARD_SHAPES:
                j = kinds.find(shape)
                while 0 <= j < hi - lo:
                    found.add(lo + j)
                    j = kinds.find(shape, j + 1)
        return sorted(found)

    def _match_at(self, st, buf, i: int, n: int, final: bool):
        """What starts at position i: (_DLP_NO | _DLP_NEED | _DLP_HIT, entry). The checks run in a fixed order and
        the first that does not say no decides."""
        b = buf[i]
        ents = self._by_first[b]
        if ents is not None and (i + 1 >= n or bytes(buf[i:i + 2]) in self._pairs):
            for ent in ents:
                t = ent.type
                res = (self._vault if t == "vault" else self._uri if t == "uri" else self._pem if t == "pem" else self._token)(st, buf, i, n, final, ent)
                if res != _DLP_NO:
                    return res, ent
        if self._luhn is not None and 48 <= b <= 57:
            return self._card(st, buf, i, n, final), None
        return _DLP_NO, None

    def feed(self, st: _DlpState, chunk, final: bool):
        """One piece of a response. Returns the bytes to pass on now (the very object that was given when nothing was
        held or replaced). `final` ends the response."""
        if st.done:
            return chunk
        raw = chunk
        try:
            t0 = st.clock()
            buf = chunk
            if st.carry:
                raw = buf = (st.carry + chunk) if chunk else st.carry
                st.carry = b""
            if not buf:
                return buf
            st.held = None
            # The first part of a value went out when the wait for the rest ended (see release). What follows of that
            # value is replaced here, so that the two parts do not add up to the value.
            cont = st.cont
            frm = 0        # bytes read as the rest of a key block: the rules below do not look at them again
            wait_at = -1   # a line of a key block that has only just begun waits for the next piece
            if cont is not None and cont.pem:
                ranges: list = []
                frm = _dlp_pem_go(cont, buf, 0, min(len(buf), cont.left), final, ranges)
                if ranges:
                    if not isinstance(buf, bytearray):
                        buf = bytearray(buf)
                    fill = None if cont.mask else self._filler(cont.rule, frm, cont.alpha)
                    b64 = _DLP_B64
                    for r in range(0, len(ranges), 2):
                        k = ranges[r]
                        e = ranges[r + 1]
                        while k < e:
                            if buf[k] == 92:
                                k += 1
                            elif b64[buf[k]]:
                                buf[k] = _DLP_STAR if fill is None else fill[k]
                            k += 1
                    st.changed = True
                cont.left -= frm
                wait_at = cont.wait_at
                if cont.stop or cont.left <= 0:
                    st.cont = None
                    wait_at = -1
            elif cont is not None:
                lim = min(len(buf), cont.left)
                rest = cont.rest
                if rest is not None:
                    # A value the operator named is known: only its own remaining bytes are replaced.
                    j = 0
                    at = cont.at
                    while j < lim and buf[j] == rest[at + j]:
                        j += 1
                    cont.at = at + j
                else:
                    j = cont.ok.match(buf, 0, lim).end()
                is_open = j == len(buf)   # the end of the value is not in this piece
                if j > 0 and ((is_open or cont.at == len(rest)) if rest is not None else (is_open or cont.len + j >= cont.min)):
                    if not isinstance(buf, bytearray):
                        buf = bytearray(buf)
                    fill = None if cont.mask else self._filler(cont.rule, j, cont.alpha)
                    # White space stays, and so does a backslash with the character after it (a line end inside a JSON string).
                    esc = cont.esc
                    for k in range(j):
                        if esc:
                            esc = False
                        elif buf[k] == 92:
                            esc = True
                        elif buf[k] > 32:
                            buf[k] = _DLP_STAR if fill is None else fill[k]
                    cont.esc = esc
                    st.changed = True
                cont.len += j
                cont.left -= j
                if not is_open or cont.left <= 0:
                    st.cont = None
            total = len(buf)
            n = total
            as_end = final
            # Past the size limit the rest of the response is not looked at.
            if st.scanned + n > self.max_scan:
                n = max(0, self.max_scan - st.scanned)
                as_end = True
                st.done = True
                st.why = "size"
            if wait_at >= 0 and not st.done:
                n = wait_at
            hold = -1
            pos = frm
            check = 16384
            looked = 0
            maxlen = self._maxlen
            tail_start = max(0, n - (maxlen - 1))
            tail_it = None
            cands: list = []
            ci = 0
            w_end = 0
            while pos < n:
                # Where the next candidate is. Up to `tail_start` a candidate is a whole prefix (or the shape of a card
                # number), found by plain searches over a window of the piece; in the last bytes of the piece half a
                # prefix counts too, so every position is asked.
                if pos < tail_start:
                    if ci >= len(cands):
                        if pos >= check:
                            check = pos + 16384
                            if st.spent + (st.clock() - t0) > self.budget_s:
                                st.done = True
                                st.why = "budget"
                                break
                        if pos < w_end:
                            pos = w_end
                            continue
                        w_end = min(tail_start, pos + 65536)
                        cands = self._candidates(buf, pos, w_end, min(n, w_end + maxlen))
                        ci = 0
                        continue
                    i = cands[ci]
                    ci += 1
                    if i < pos:
                        continue
                else:
                    if tail_it is None:
                        tail_it = self._first_rx.finditer(buf, pos, n)
                    m = next(tail_it, None)
                    if m is None:
                        break
                    i = m.start()
                    if i < pos:
                        continue
                b = buf[i]
                if b < 32 and b not in (9, 10, 12, 13, 27) or b in (0xC0, 0xC1) or b >= 0xF5:
                    st.done = True
                    st.why = "binary"
                    break
                # The time spent on this response is looked at every 16 KiB and every 32 candidates, inside a piece too.
                looked += 1
                if i >= check or looked >= 32:
                    looked = 0
                    check = i + 16384
                    if st.spent + (st.clock() - t0) > self.budget_s:
                        st.done = True
                        st.why = "budget"
                        break
                res, ent = self._match_at(st, buf, i, n, as_end)
                if res == _DLP_NO:
                    pos = i + 1
                    continue
                if res == _DLP_NEED:
                    hold = i
                    st.held = ent if ent is not None else _DLP_CARD_ENT
                    break
                rule = ent.rule if ent is not None else self._luhn
                s, e, nxt = st.m
                # A value this engine issued itself (a canary from a decoy or from an earlier swap) is left alone.
                mine = ent is not None and ent.type != "pem" and buf.find(self._pfx_u, s, e) >= 0 and self._canary_in(bytes(buf[s:e]).decode("latin1")) != ""
                if not mine:
                    rep, act = self._replacement(st, buf, ent, rule, s, e)
                    if rep is not None and len(rep) == e - s:
                        if not isinstance(buf, bytearray):
                            buf = bytearray(buf)
                        buf[s:e] = rep
                        st.changed = True
                    else:
                        act = "detect"
                    if st.found is None:
                        st.found = {}
                    key = (rule["id"], act)
                    cur = st.found.get(key)
                    if cur is not None:
                        cur["n"] += 1
                    else:
                        st.found[key] = {"rule": rule["id"], "cls": rule["cls"], "act": act, "n": 1}
                pos = nxt if nxt > i else i + 1
            st.scanned += n
            st.spent += st.clock() - t0
            if not st.done and st.spent > self.budget_s:
                st.done = True
                st.why = "budget"
            if st.done or hold < 0:
                hold = wait_at if wait_at >= 0 and not st.done else total
            if hold < total:
                st.carry = bytes(buf[hold:])
            if hold == total and buf is chunk:
                out = chunk
            else:
                out = bytes(buf[:hold]) if hold < total or isinstance(buf, bytearray) else buf
            if hold:
                st.tail = (st.tail + bytes(buf[max(0, hold - 4):hold]))[-4:]
            return out
        except Exception:
            st.done = True
            st.why = "error"
            st.carry = b""
            return raw

    @staticmethod
    def _started(held, c: bytes) -> bool:
        """Whether what waited (`c`) is the start of a value beyond doubt, not text that mentions one or begins like one:
        a key block with its first line, a line end and 32 characters of key material (small letters, capitals and digits among them); a prefixed value with its prefix
        and eight characters of more than one kind; a value the operator named with twelve characters; an address with
        eight characters of a password that is no plain word, port number or placeholder. A card number is never taken
        as begun: its check digit comes last."""
        typ = held.type
        if typ == "pem":
            j = c.find(b"PRIVATE KEY-----")
            if j < 11:
                return False
            j += 16
            body = j
            n = len(c)
            # the line end: CR, LF, or the two characters \r, \n of a key inside a JSON string
            while j < n:
                if c[j] == 13 or c[j] == 10:
                    j += 1
                elif c[j] == 92 and j + 1 < n and (c[j + 1] == 110 or c[j + 1] == 114):
                    j += 2
                else:
                    break
            if j == body:
                return False
            # key material mixes small letters, capitals and digits; a row of x, a hash in hex, a path or words do not
            k = _DLP_B64_RUN_RX.match(c, j, min(n, j + 128)).end()
            return k - j >= 32 and _DLP_LOWER_RX.search(c, j, k) is not None and _DLP_UPPER_RX.search(c, j, k) is not None and _DLP_DIGIT_RX.search(c, j, k) is not None
        if typ == "vault":
            return 12 <= len(c) < len(held.a)
        if typ == "prefix" or typ == "fixed":
            a = len(held.a)
            if len(c) < a + 8:
                return False
            # a word or a name in one kind of letter is not a value: two of lower case, upper case and digits are needed
            return ((1 if _DLP_LOWER_RX.search(c, a) else 0) + (1 if _DLP_UPPER_RX.search(c, a) else 0) + (1 if _DLP_DIGIT_RX.search(c, a) else 0)) >= 2
        if typ == "uri":
            at = c.find(b"://")
            # a host in brackets is an IPv6 address: the colons in it divide numbers, not a user name from a password
            colon = -1 if at < 0 or c[at + 3:at + 4] == b"[" else c.find(b":", at + 3)
            # with the @ in what waited, the password was whole and has been looked at
            if colon < 0 or c.find(b"@", colon) >= 0:
                return False
            ln = len(c) - colon - 1
            if ln < 8 or c[colon + 1] in (36, 123, 37, 91, 42, 40):   # a placeholder: $VAR {x} %s [x] *** (x)
                return False
            # a port: one to five digits and then anything but a letter or a digit (the next host of a list of hosts)
            if _DLP_PORT_RX.match(c, colon + 1):
                return False
            if ln < 16:
                classes = ((1 if _DLP_LOWER_RX.search(c, colon + 1) else 0) | (2 if _DLP_UPPER_RX.search(c, colon + 1) else 0)
                           | (4 if _DLP_DIGIT_RX.search(c, colon + 1) else 0) | (8 if _DLP_OTHER_RX.search(c, colon + 1) else 0))
                return classes not in (1, 2, 4, 8)
            return True
        return False

    def release(self, st: _DlpState):
        """What is still waiting goes out (the next piece did not come in time). It is looked at as if the response
        ended here, and when its rule replaces values, the rest of the value is replaced when it comes (see feed): a
        value written in two pieces with a pause between them does not go out whole. Never raises."""
        c = st.carry
        held = st.held
        st.carry = b""
        st.held = None
        if not c:
            return c
        st.partial += 1
        try:
            rule = (held.rule or self._luhn) if held is not None else None
            # The start of a line of a key block waited (see _dlp_pem_go, `let_go`).
            if held is None and st.cont is not None and st.cont.pem:
                ct = st.cont
                if ct.last or st.done:
                    st.cont = None
                else:
                    ranges: list = []
                    _dlp_pem_go(ct, c, 0, len(c), False, ranges, False, True)
                    if ranges:
                        fill = None if ct.mask else self._filler(ct.rule, len(c), ct.alpha)
                        out_c = bytearray(c)
                        b64 = _DLP_B64
                        for r in range(0, len(ranges), 2):
                            k = ranges[r]
                            e = ranges[r + 1]
                            while k < e:
                                if out_c[k] == 92:
                                    k += 1
                                elif b64[out_c[k]]:
                                    out_c[k] = _DLP_STAR if fill is None else fill[k]
                                k += 1
                        c = bytes(out_c)
                        st.changed = True
                    ct.left -= len(c)
                    if ct.stop or ct.left <= 0:
                        st.cont = None
            # Digits that waited are let go as they are: whether they are a card number depends on the digits still to come.
            if rule is None or not self.swap or rule["act"] == "detect" or st.done or held.type == "card":
                st.tail = (st.tail + c[-4:])[-4:]
                return c
            st.carry = c
            out = self.feed(st, b"", True)
            waited = out   # what waited, as the last look left it (the Node.js engine looks at the same bytes: a value it replaced is read as replaced)
            if st.carry:
                out = (out + st.carry) if out else st.carry
                st.carry = b""
            st.held = None
            # What follows is replaced only when what waited is the start of a value beyond doubt: a piece that merely
            # ends with the first characters of a rule (a hyphen, the first letter of a prefix) is ordinary text.
            if not st.done and self._started(held, waited):
                typ = held.type
                if typ == "pem":
                    # What waited is read once more the way what follows will be read: when it already ends in
                    # something that is not key material (a sentence, the END line), nothing follows.
                    # A key block is followed as far as a whole one is looked at, no further.
                    ct = _DlpCont(rule, None, _DLP_ALPHABETS["b64"], rule["act"] == "mask", len(c), 0, _DLP_PEM_MAX - len(c))
                    ct.pem = True
                    _dlp_pem_go(ct, waited, waited.find(b"PRIVATE KEY-----") + 16, len(waited), False, [], True)
                    if not ct.stop and not ct.last and ct.left > 0:
                        st.cont = ct
                    return out
                # a prefixed value goes on in the characters its rule names, nothing else
                st.cont = _DlpCont(rule, held.run if (typ == "prefix" or typ == "fixed") and held.run is not None else _DLP_GOES_ON,
                                   held.alpha or _DLP_ALPHABETS["b62"],
                                   rule["act"] == "mask", len(c),
                                   (rule.get("min") or 0) if typ in ("prefix", "fixed") else 0,
                                   # as far as the longest value of the rule goes, no further
                                   len(held.a) - len(c) if typ == "vault" else _DLP_URI_SPAN if typ == "uri" else max(0, (rule.get("max") or 0) - len(c)),
                                   held.a if typ == "vault" else None,
                                   len(waited) > 0 and waited[-1] == 92 and not (len(waited) > 1 and waited[-2] == 92))
            return out
        except Exception:
            st.done = True
            st.why = "error"
            st.carry = b""
            st.cont = None
            return c


def _dlp_target(eng: _DlpEngine, status: int, header, path: str = "") -> bool:
    """Whether a response is looked at, decided once from its status line and headers (`header(name)` -> lower-case
    value or ''). `path` is the request path: a script, a style sheet or an SVG image is left alone when the
    response says it is one. The path alone decides nothing, because whoever sends the request chooses it."""
    if status < 200 or status in (204, 206, 304):
        return False
    ct = header("content-type")
    if not ct or not ct.startswith(eng.ct) or _DLP_UTF16_RX.search(ct):
        return False
    if path and len(path) <= _MAX_PATH:
        m = _DLP_STATIC_RX.search(path.lower())
        if m is not None and _DLP_STATIC_CT_RX[m.group(1)].match(ct.strip()):
            return False
    ce = header("content-encoding")
    if ce and ce != "identity":
        # Compressed by the application (a compression middleware mounted after this one): not looked at, and counted.
        if eng.skipped is not None:
            eng.skipped["encoded"] = eng.skipped.get("encoded", 0) + 1
        return False
    if header("content-range") or header("content-disposition").startswith("attachment"):
        return False
    return True


def _dlp_usage(s):
    w = s._dlp_n["win"]
    s._dlp_n["win"] = {"scanned": 0, "hits": 0, "swapped": 0, "skipped_budget": 0}
    return w if (w["scanned"] or w["hits"]) else None


def _dlp_clear(s) -> None:
    s._dlp = None


# ---- Follow-up pages for a quarantined client (the `maze` policy section) ---------------------------------------------
# A decoy can carry one more line: a link, signed for the address that was given the decoy. When that address
# (already quarantined by then) follows the link, it gets another made-up document with more links, and so on: a
# client that keeps following them spends its requests and its time on pages that lead nowhere. That is all this
# does. It only ever answers a request that reached this server; it connects to nothing and sends nothing anywhere.
#
# Who gets such a page: a quarantined address, alone (not narrowed to a forwarded client or a User-Agent), holding
# a link this installation signed in the last 24 hours. "Quarantined" is the local quarantine of this process, or
# the link itself while it is younger than a quarantine lasts and signed for this very address: it is only ever
# put into a decoy for an address that was quarantined in the same moment, so it says that another worker with the
# same seed holds that quarantine. Known crawlers, the allow-list, `is_protected` callers, private addresses and
# requests with the QA token never get a page, and a link that does not verify is passed to the application
# without a trace. Following a link quarantines nobody.
#
# It is off unless the operator switches it on (`maze` / REDME_SHIELD_MAZE) and the rule server sends the section,
# and a policy can only lower what the operator chose. A policy describes pages as data: a shape and a format from
# the fixed lists below, field names and field kinds. The renderers below are the only code that writes a page;
# there is no markup, script or address in a policy, and a link in a page can only point back into these pages.
# Every limit has a fixed maximum here (_MAZE_LIMITS); over a limit the answer is the ordinary refusal.
# A slow download is written only where a waiting response holds no worker (the ASGI middleware, on asyncio). The
# WSGI middleware never writes one: a link to one gets an ordinary page there.
_MAZE_CAP = "maze1"
_CHAIN_CAP = "chain1"
_MAZE_MODES = ("off", "observe", "on")
_MAZE_TPL_MAX = 64
_MAZE_FIELDS_MAX = 24
_MAZE_WORDS_MAX = 512
_MAZE_CENTRAL_MAX = 32
_MAZE_SECTION_BYTES = 64 * 1024
# name: (lowest, fixed maximum, value used when the operator names none)
_MAZE_LIMITS = {
    "conc": (1, 64, 8),                    # slow downloads in progress at once
    "per_ip_min": (1, 120, 30),            # pages per address per minute
    "global_min": (1, 6000, 600),          # pages per process per minute
    "max_bytes": (1024, 262144, 65536),    # bytes in one answer
    "drip_ms": (0, 60000, 20000),          # how long a slow download may last
    "drip_bps": (64, 2048, 512),           # its bytes per second
    "session_reqs": (1, 2000, 400),        # pages per decoy link
}
_MAZE_STARTS_PER_S = 100                   # pages per process per second, whatever the minute limit says
_MAZE_TOKEN_LEN = 47
_MAZE_TOKEN_TTL_S = 86400
_MAZE_TRACK = 4096                         # addresses and links counted at once
_MAZE_TOKEN_RX = re.compile(r"[0-9a-f]{24}[1-4][0-9a-f]{22}")
_MAZE_TAIL_RX = re.compile(r"/[a-z0-9_.-]{1,40}")
_MAZE_NAME_RX = re.compile(r"[A-Za-z0-9_.-]{1,40}")
_MAZE_ID_RX = re.compile(r"[A-Za-z0-9_.-]{1,24}")
_MAZE_WORD_RX = re.compile(r"[a-z]{1,16}")
_MAZE_SALT_RX = re.compile(r"[0-9a-z]{8,32}")
_MAZE_TITLE_RX = re.compile(r"[A-Za-z0-9 _.,:()/#+-]{1,80}")
_MAZE_NOTICE_RX = re.compile(r"[\x20-\x7e]{0,400}")
_MAZE_CENTRAL_RX = re.compile(r"(https://[a-z0-9](?:[a-z0-9.-]{0,98}[a-z0-9])?(?::[0-9]{1,5})?)/c/tr1_[0-9a-f]{10}_[0-9a-f]{8}_[0-9a-f]{8}_zc_[0-9a-f]{16}")
_MAZE_SHAPE_CTS = {"list": ("json", "yaml", "xml", "html"), "kv": ("dotenv", "ini", "yaml", "json", "xml"), "doc": ("html", "json", "yaml", "xml"), "drip": ("bin",)}
_MAZE_CTS = {"json": "application/json; charset=utf-8", "dotenv": "text/plain; charset=utf-8", "yaml": "text/plain; charset=utf-8",
             "ini": "text/plain; charset=utf-8", "xml": "application/xml; charset=utf-8", "html": "text/html; charset=utf-8", "bin": "application/octet-stream"}
_MAZE_STACKS = ("any", "node", "python", "go", "php", "ruby", "java")
_MAZE_KINDS = ("id", "word2", "ts", "int", "link", "canary_key", "canary_uri", "central", "hex")
_MAZE_ARG = {"link": (1, 4), "hex": (4, 64), "int": (1, 10 ** 9)}
_MAZE_TPL_KEYS = {"list": ("fields", "n", "wrap", "next"), "kv": ("keys", "title"), "doc": ("fields", "title"), "drip": ("label",)}
_MAZE_BASE_KEYS = ("id", "layer", "ct", "shape", "st")
_MAZE_SECTION_KEYS = ("mode", "salt", "limits", "notice", "tpl", "words", "central")
# Path words: two of them, chosen by the installation's own key, make the path under which these pages live.
_MAZE_PATH_WORDS = (
    "ops svc core data sync mgmt node pool vault stage build batch queue store cache relay audit index meta state shard backup export report "
    "config deploy cluster service internal private system console control gateway storage archive records account billing project release runtime monitor metrics "
    "events tasks jobs logs bucket volume portal manage panel tools infra platform registry secrets settings staging support tenant").split(" ")
# Which decoys get the link line, and how a comment starts in each ('=' is a NAME=value line).
_MAZE_DECOY_LINK = {"env": "=", "aws_credentials": "# ", "ci": "# ", "kube": "# ", "npmrc": "# ", "php": "// ", "sql": "-- ", "ssh": "# ", "git_config": "# "}
# {W0}…{W5}: the names the decoys of this installation agree on (see Shield._decoy_world).
_MAZE_URI_FORMS = ("postgres://{W1}:{T}@{W0}:5432/{W2}", "redis://default:{T}@cache.internal:6379/0",
                   "https://{W5}:{T}@{W3}/{W4}.git", "amqp://svc:{T}@queue.internal:5672/main")
_MAZE_HEADERS = (("Cache-Control", "private, no-store"), ("X-Robots-Tag", "noindex, nofollow"), ("Content-Security-Policy", "default-src 'none'"),
                 ("X-Content-Type-Options", "nosniff"))


def _maze_json_len(v) -> int:
    """The length of a value as compact JSON with every character outside ASCII written as an escape: the size a
    section is measured by, the same number in every engine and on the rule server."""
    if v is None:
        return 4
    if v is True:
        return 4
    if v is False:
        return 5
    if isinstance(v, int):
        return len(str(v))
    if isinstance(v, float):
        return len(str(int(v))) if v.is_integer() else len(repr(v))
    if isinstance(v, str):
        n = 2
        for ch in v:
            c = ord(ch)
            if c == 34 or c == 92:
                n += 2
            elif c < 32:
                n += 2 if c in (8, 9, 10, 12, 13) else 6
            elif c <= 127:
                n += 1
            else:
                n += 6 if c <= 0xFFFF else 12
        return n
    if isinstance(v, list):
        return 2 + max(0, len(v) - 1) + sum(_maze_json_len(x) for x in v)
    return 2 + max(0, len(v) - 1) + sum(_maze_json_len(k) + 1 + _maze_json_len(x) for k, x in v.items())


def _maze_pairs_fault(v) -> str:
    """A list of [name, kind] or [name, kind, n]: '' when well formed, 'drop' when a kind is not known, else a reason."""
    if not isinstance(v, list) or not v or len(v) > _MAZE_FIELDS_MAX:
        return "bad_fields"
    seen = set()
    for p in v:
        if not isinstance(p, list) or len(p) not in (2, 3) or not isinstance(p[0], str) or not isinstance(p[1], str):
            return "bad_fields"
        if not _MAZE_NAME_RX.fullmatch(p[0]) or p[0] in seen:
            return "bad_name"
        seen.add(p[0])
        if p[1] not in _MAZE_KINDS:
            return "drop"
        if len(p) == 3:
            rng = _MAZE_ARG.get(p[1])
            if rng is None or _policy_int(p[2], rng[0], rng[1]) is None:
                return "bad_fields"
    return ""


def _maze_tpl_fault(t) -> str:
    """One page description: '' when usable, 'drop' when it names a kind this release does not know (it is left out
    and the section stays), else the reason the whole section is refused."""
    if not isinstance(t, dict):
        return "bad_tpl"
    if not isinstance(t.get("id"), str) or not _MAZE_ID_RX.fullmatch(t["id"]):
        return "bad_name"
    if _policy_int(t.get("layer"), 1, 4) is None:
        return "bad_tpl"
    shape, ct, st = t.get("shape"), t.get("ct"), t.get("st", "any")
    if not isinstance(shape, str) or not isinstance(ct, str) or not isinstance(st, str):
        return "bad_tpl"
    if shape not in _MAZE_SHAPE_CTS or ct not in _MAZE_CTS or st not in _MAZE_STACKS:
        return "drop"
    if ct not in _MAZE_SHAPE_CTS[shape]:
        return "bad_tpl"
    for k in t:
        if k not in _MAZE_BASE_KEYS and k not in _MAZE_TPL_KEYS[shape]:
            return "bad_key"
    if shape == "drip":
        return "" if isinstance(t.get("label"), str) and _MAZE_NAME_RX.fullmatch(t["label"]) else "bad_name"
    if "title" in t and (not isinstance(t["title"], str) or not _MAZE_TITLE_RX.fullmatch(t["title"])):
        return "bad_name"
    for k in ("wrap", "next"):
        if k in t and (not isinstance(t[k], str) or not _MAZE_NAME_RX.fullmatch(t[k])):
            return "bad_name"
    f = _maze_pairs_fault(t.get("keys") if shape == "kv" else t.get("fields"))
    if f:
        return f
    if shape == "list":
        n = t.get("n")
        if not isinstance(n, list) or len(n) != 2:
            return "bad_tpl"
        n0, n1 = _policy_int(n[0], 1, 64), _policy_int(n[1], 1, 64)
        if n0 is None or n1 is None or n0 > n1:
            return "bad_tpl"
    if shape == "doc" and "title" not in t:
        return "bad_tpl"
    return ""


def _validate_maze(sec, now: int = 0) -> dict:
    """The `maze` section. One fault refuses the whole section; a page description with an unknown kind is left out
    alone. A limit above this engine's fixed maximum is cut to it.
    Value: {mode, salt, limits, notice, tpl, words, central}."""
    if not isinstance(sec, dict):
        return {"reason": "bad_type"}
    for k in sec:
        if k not in _MAZE_SECTION_KEYS:
            return {"reason": "bad_key"}
    if _maze_json_len(sec) > _MAZE_SECTION_BYTES:
        return {"reason": "too_large"}
    if sec.get("mode") not in ("observe", "on"):
        return {"reason": "bad_mode"}
    if not isinstance(sec.get("salt"), str) or not _MAZE_SALT_RX.fullmatch(sec["salt"]):
        return {"reason": "bad_salt"}
    if not isinstance(sec.get("limits"), dict):
        return {"reason": "bad_limits"}
    limits = {}
    for k, v in sec["limits"].items():
        if k not in _MAZE_LIMITS:
            return {"reason": "bad_limits"}
        iv = _policy_int(v, _MAZE_LIMITS[k][0], _POLICY_MAX_INT)
        if iv is None:
            return {"reason": "bad_limits"}
        limits[k] = min(iv, _MAZE_LIMITS[k][1])
    notice = sec.get("notice", "")
    if not isinstance(notice, str) or not _MAZE_NOTICE_RX.fullmatch(notice):
        return {"reason": "bad_notice"}
    if not isinstance(sec.get("tpl"), list):
        return {"reason": "bad_tpl"}
    if len(sec["tpl"]) > _MAZE_TPL_MAX:
        return {"reason": "too_many"}
    tpl, ids = [], set()
    for t in sec["tpl"]:
        f = _maze_tpl_fault(t)
        if f == "drop":
            continue
        if f:
            return {"reason": f}
        if t["id"] in ids:
            return {"reason": "bad_tpl"}
        ids.add(t["id"])
        rows = t.get("keys") if t["shape"] == "kv" else t.get("fields")
        n = t.get("n")
        tpl.append({
            "id": t["id"], "layer": int(t["layer"]), "ct": t["ct"], "shape": t["shape"], "st": t.get("st", "any"),
            "title": t["title"] if isinstance(t.get("title"), str) else "", "wrap": t["wrap"] if isinstance(t.get("wrap"), str) else "items",
            "next": t["next"] if isinstance(t.get("next"), str) else "next", "label": t["label"] if isinstance(t.get("label"), str) else "",
            "n": (int(n[0]), int(n[1])) if isinstance(n, list) else (1, 1),
            "fields": [(p[0], p[1], int(p[2]) if len(p) == 3 else 0) for p in rows] if isinstance(rows, list) else [],
        })
    if not tpl:
        return {"reason": "no_templates"}
    words = sec.get("words")
    if not isinstance(words, list) or not (8 <= len(words) <= _MAZE_WORDS_MAX) or any(not isinstance(w, str) or not _MAZE_WORD_RX.fullmatch(w) for w in words):
        return {"reason": "bad_words"}
    central = sec.get("central", [])
    if not isinstance(central, list) or len(central) > _MAZE_CENTRAL_MAX:
        return {"reason": "bad_central"}
    for u in central:
        if not isinstance(u, str) or len(u) > 200 or not _MAZE_CENTRAL_RX.fullmatch(u):
            return {"reason": "bad_central"}
    if len(set(central)) != len(central):
        return {"reason": "bad_central"}
    return {"value": {"mode": sec["mode"], "salt": sec["salt"], "limits": limits, "notice": notice, "tpl": tpl, "words": list(words), "central": list(central)}}


# The `chain` section: literal host-name endings, each with a leading dot, at least two labels and a first label of
# three characters or more. Used only to recognise a call-back host in a request a rule has already acted on.
_CHAIN_MAX = 64
_CHAIN_SUFFIX_RX = re.compile(r"\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}")


def _validate_chain(sec, now: int = 0) -> dict:
    if not isinstance(sec, dict):
        return {"reason": "bad_type"}
    for k in sec:
        if k != "oast":
            return {"reason": "bad_key"}
    o = sec.get("oast", [])
    if not isinstance(o, list):
        return {"reason": "bad_type"}
    if len(o) > _CHAIN_MAX:
        return {"reason": "too_many"}
    for s in o:
        if not isinstance(s, str) or len(s) > 100 or not _CHAIN_SUFFIX_RX.fullmatch(s) or len(s[1:].split(".")[0]) < 3:
            return {"reason": "bad_entry"}
    if len(set(o)) != len(o):
        return {"reason": "bad_entry"}
    return {"value": {"oast": list(o)}}


# A host name as it may be reported: lower-case labels and a top-level name of letters, or a public IPv4 address.
_CB_HOST_RX = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}")
_CB_IPV4_RX = re.compile(r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}")
_CB_HOST_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-.")
_CB_PCT_RX = re.compile(r"%([0-9a-fA-F]{2})")


def _cb_host_ok(h: str) -> bool:
    if not h or len(h) > 253:
        return False
    if _CB_IPV4_RX.fullmatch(h):
        a = _parse_ip(h)
        return a is not None and str(a) == h and not _is_protected_ip(a)
    return _CB_HOST_RX.fullmatch(h) is not None


def _cb_host_at(t: str, i: int) -> str:
    j = i
    n = len(t)
    while j < n and j - i <= 253 and t[j] in _CB_HOST_CHARS:
        j += 1
    h = t[i:j].rstrip(".")
    return h if _cb_host_ok(h) else ""


def _cb_unescape(m) -> str:
    c = int(m.group(1), 16)
    if 32 <= c < 127:
        return chr(c)
    return "\n" if c in (10, 13) else m.group(0)


def callback_host(path: str, query: str = "", suffixes=()) -> dict | None:
    """The call-back host named in an attack request, or None. Looked for only in the path and query of a request a
    rule has already acted on, and only in three fixed forms: a `${jndi:<scheme>://host` lookup, a host under one of
    the endings in `suffixes` (from the `chain` policy section), and `curl` / `wget` followed by a host right after a
    shell separator. An ordinary parameter that carries an address (`?url=`, `?redirect_uri=`) is never read.
    Returns {"h": host, "k": "jndi" | "oast" | "cmdi"}."""
    t = f"{str(path or '')[:_MAX_PATH]}?{str(query or '')[:_MAX_QUERY]}"
    if "%" in t:
        t = _CB_PCT_RX.sub(_cb_unescape, t)
    t = _ascii_lower(t)
    n = len(t)
    i = t.find("${jndi:")
    tries = 0
    while i >= 0 and tries < 4:
        j = i + 7
        s0 = j
        while j < n and j - s0 < 8 and "a" <= t[j] <= "z":
            j += 1
        if j - s0 >= 2 and t.startswith("://", j):
            h = _cb_host_at(t, j + 3)
            if h:
                return {"h": h, "k": "jndi"}
        i = t.find("${jndi:", i + 7)
        tries += 1
    for sfx in list(suffixes)[:_CHAIN_MAX]:
        at = t.find(sfx)
        tries = 0
        while at >= 0 and tries < 4:
            end = at + len(sfx)
            if end >= n or t[end] not in _CB_HOST_CHARS:
                b = at
                while b > 0 and at - b < 200 and t[b - 1] in _CB_HOST_CHARS:
                    b -= 1
                h = t[b:end].lstrip(".-")
                if len(h) > len(sfx) - 1 and _cb_host_ok(h):
                    return {"h": h, "k": "oast"}
            at = t.find(sfx, at + 1)
            tries += 1
    for tool in ("curl", "wget"):
        at = t.find(tool)
        tries = 0
        while at >= 0 and tries < 4:
            b = at
            while b > 0 and t[b - 1] in " +":
                b -= 1
            lead = t[b - 1] if b > 0 else ""
            sep = lead in (";", "|", "`", "\n") or (lead == "(" and b > 1 and t[b - 2] == "$") or (lead == "&" and b > 1 and t[b - 2] == "&")
            j = at + 4
            j0 = j
            while True:
                if j < n and t[j] in " +":
                    j += 1
                elif t.startswith("${ifs}", j):
                    j += 6
                elif t.startswith("$ifs", j):
                    j += 4
                else:
                    break
            if sep and j > j0:
                if t.startswith("http://", j):
                    j += 7
                elif t.startswith("https://", j):
                    j += 8
                h = _cb_host_at(t, j)
                if h:
                    return {"h": h, "k": "cmdi"}
            at = t.find(tool, at + 4)
            tries += 1
    return None


_ASCII_LOWER = {c: c + 32 for c in range(65, 91)}


def _ascii_lower(s: str) -> str:
    """Lower case for A-Z only, so that positions in the text stay what they are in every engine."""
    return s.lower() if s.isascii() else s.translate(_ASCII_LOWER)


class _MazeRng:
    """Numbers for a page: a small generator seeded from the installation key, the policy salt and the link, so that
    a page is the same on every worker and in every engine, and different for every installation and every link."""
    __slots__ = ("a",)

    def __init__(self, seed: bytes):
        self.a = int.from_bytes(seed[:4], "big")

    def next(self) -> int:
        a = self.a = (self.a + 0x6D2B79F5) & 0xFFFFFFFF
        t = ((a ^ (a >> 15)) * (a | 1)) & 0xFFFFFFFF
        t ^= (t + (((t ^ (t >> 7)) * (t | 61)) & 0xFFFFFFFF)) & 0xFFFFFFFF
        return (t ^ (t >> 14)) & 0xFFFFFFFF

    def take(self, n: int) -> bytes:
        """The next `n` bytes of a slow download: four from every number, a last incomplete group cut short."""
        out = bytearray()
        while len(out) < n:
            out += self.next().to_bytes(4, "big")
        return bytes(out[:n])


_MAZE_TEXT_ESC = {ord("&"): "&#38;", ord("<"): "&#60;", ord(">"): "&#62;", ord('"'): "&#34;", ord("'"): "&#39;"}
_MAZE_JSON_ESC = {ord('"'): '\\"', ord("\\"): "\\\\"}


def _maze_render(m: dict, tok: dict, stream: bool, hb, mint, canary_for, world):
    """Writes one page. `m` is the section in force (see Shield._maze_apply), `tok` the link. Returns None when there
    is no page for the link, else {id, layer, content_type, body} or, for a slow download,
    {id, layer, content_type, label, drip: {total, bps, ms, seed}}."""
    pick = m["pick"][1 if stream else 0]
    cands = pick[tok["layer"]]
    if not cands:
        return None
    tp = cands[tok["cur"] % len(cands)]
    lim = m["lim"]
    seed = hb(f"mr|{m['salt']}|{tok['head']}")
    if tp["shape"] == "drip":
        return {"id": tp["id"], "layer": tp["layer"], "content_type": _MAZE_CTS["bin"], "label": tp["label"],
                "drip": {"total": min(lim["max_bytes"], (lim["drip_ms"] * lim["drip_bps"]) // 1000), "bps": lim["drip_bps"], "ms": lim["drip_ms"], "seed": seed}}
    rng = _MazeRng(seed).next
    words = m["words"]
    nwords = len(words)
    prefix = m["prefix"]
    central = m["central"]

    def link(layer: int, cur: int) -> str:
        cc = pick[layer]
        to = cc[cur % len(cc)] if cc else None
        return prefix + mint(tok, layer, cur) + (("/" + to["label"].lower()) if to is not None and to["shape"] == "drip" else "")

    def canary() -> str:
        return canary_for("%03x" % (rng() & 0xFFF))

    def uri() -> str:
        form = _MAZE_URI_FORMS[rng() % len(_MAZE_URI_FORMS)].replace("{T}", canary())
        for i in range(6):
            form = form.replace("{W%d}" % i, world[i])
        return form

    def value(kind: str, n: int):
        # (text, is a number)
        if kind == "id":
            return str(100000 + rng() % 900000), True
        if kind == "int":
            return str(rng() % ((n or 10000) + 1)), True
        if kind == "word2":
            a = words[rng() % nwords]
            return a + "-" + words[rng() % nwords], False
        if kind == "ts":
            return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(tok["t"] - rng() % 7776000)), False
        if kind == "hex":
            want = n or 16
            s = ""
            while len(s) < want:
                s += "%08x" % rng()
            return s[:want], False
        if kind == "link":
            layer = n or min(tp["layer"] + 1, 4)
            return link(layer, rng() & 0xFFFFFF), False
        if kind == "canary_key":
            return canary(), False
        if kind == "central" and central:
            return central[rng() % len(central)] + "/" + tok["orig"], False
        if kind in ("central", "canary_uri"):  # without a usable central address the field is filled like `canary_uri`
            return uri(), False
        return "", False

    def row(fields):
        out = []
        for f in fields:
            v = value(f[1], f[2])
            out.append((f[0], v[0], v[1], f[1] == "link"))
        return out

    ct = tp["ct"]
    notice = "" if tp["shape"] == "list" else m["notice"]
    cap = lim["max_bytes"]

    def json_pair(p):
        return f'"{p[0]}":{p[1]}' if p[2] else f'"{p[0]}":"{p[1]}"'

    def yaml_pair(p):
        return f"{p[0]}: {p[1]}" if p[2] else f'{p[0]}: "{p[1]}"'

    def cell(p):
        return f'<a href="{p[1]}" rel="nofollow">{p[1]}</a>' if p[3] else p[1]

    def html_head(title):
        return f'<!doctype html>\n<html lang="en"><head><meta charset="utf-8"><meta name="robots" content="noindex,nofollow"><title>{title}</title></head><body>\n<h1>{title}</h1>\n'

    if tp["shape"] == "list":
        count = tp["n"][0] + rng() % (tp["n"][1] - tp["n"][0] + 1)
        items = []
        size = 0
        for k in range(count):
            r = row(tp["fields"])
            if ct == "json":
                one = "{" + ",".join(json_pair(p) for p in r) + "}"
            elif ct == "yaml":
                one = "".join(("    " if x else "  - ") + yaml_pair(p) + "\n" for x, p in enumerate(r))
            elif ct == "xml":
                one = "  <item>\n" + "".join(f'    <entry name="{p[0]}">{p[1]}</entry>\n' for p in r) + "  </item>\n"
            else:
                one = "<tr>" + "".join(f"<td>{cell(p)}</td>" for p in r) + "</tr>\n"
            if k and size + len(one) > cap - 512:
                break
            size += len(one) + 1
            items.append(one)
        more = link(tp["layer"], (tok["cur"] + len(cands)) & 0xFFFFFF)
        if ct == "json":
            body = f'{{"{tp["wrap"]}":[{",".join(items)}],"{tp["next"]}":"{more}"}}\n'
        elif ct == "yaml":
            body = f'{tp["wrap"]}:\n{"".join(items)}{tp["next"]}: "{more}"\n'
        elif ct == "xml":
            body = f'<?xml version="1.0" encoding="UTF-8"?>\n<list name="{tp["wrap"]}">\n{"".join(items)}  <next name="{tp["next"]}">{more}</next>\n</list>\n'
        else:
            body = (html_head(tp["wrap"]) + "<table>\n<tr>" + "".join(f"<th>{f[0]}</th>" for f in tp["fields"]) + "</tr>\n" + "".join(items)
                    + f'</table>\n<p><a href="{more}" rel="nofollow">{tp["next"]}</a></p>\n</body></html>\n')
    else:
        r = row(tp["fields"])
        title = tp["title"]
        if ct == "json":
            names = {f[0] for f in tp["fields"]}
            parts = []
            if title and "title" not in names:
                parts.append(f'"title":"{title}"')
            if notice and "notice" not in names:
                parts.append(f'"notice":"{notice.translate(_MAZE_JSON_ESC)}"')
            parts.extend(json_pair(p) for p in r)
            body = "{" + ",".join(parts) + "}\n"
        elif ct == "yaml":
            body = (f"# {title}\n" if title else "") + (f"# {notice}\n" if notice else "") + "".join(yaml_pair(p) + "\n" for p in r)
        elif ct == "dotenv":
            body = (f"# {title}\n" if title else "") + (f"# {notice}\n" if notice else "") + "".join(f"{p[0]}={p[1]}\n" for p in r)
        elif ct == "ini":
            body = (f"; {notice}\n" if notice else "") + f"[{title or 'default'}]\n" + "".join(f"{p[0]} = {p[1]}\n" for p in r)
        elif ct == "xml":
            body = ('<?xml version="1.0" encoding="UTF-8"?>\n<document' + (f' title="{title}"' if title else "") + ">\n"
                    + (f"  <notice>{notice.translate(_MAZE_TEXT_ESC)}</notice>\n" if notice else "")
                    + "".join(f'  <entry name="{p[0]}">{p[1]}</entry>\n' for p in r) + "</document>\n")
        else:
            body = (html_head(title) + (f"<p>{notice.translate(_MAZE_TEXT_ESC)}</p>\n" if notice else "") + "<ul>\n"
                    + "".join(f"<li>{p[0]}: {cell(p)}</li>\n" for p in r) + "</ul>\n</body></html>\n")
    if len(body) > cap:
        body = body[:cap]
    return {"id": tp["id"], "layer": tp["layer"], "content_type": _MAZE_CTS[ct], "body": body.encode("ascii", "replace")}


def _maze_usage(s):
    w = s._mz["win"]
    s._mz["win"] = {"served": 0, "bytes": 0, "refused_cap": 0}
    return w if (w["served"] or w["refused_cap"]) else None


def _maze_clear(s) -> None:
    s._maze = None


def _chain_apply(s, value) -> None:
    s._chain = {"oast": tuple(value["oast"])}


def _chain_clear(s) -> None:
    s._chain = None


# The sections this engine can enforce. A handler is the only code that reads its section:
#   cap       what the engine tells the rule server it understands (sent as `x-shield-caps`);
#   enabled   (shield) -> bool: the local switch. A section that is off is neither announced nor applied;
#   validate  (section, now_unix_seconds) -> {"value": ...} | {"reason": code}: pure, and all or nothing;
#   apply     (shield, value): put a validated value in force;
#   clear     (shield): back to the behaviour without the section;
#   usage     optional (shield) -> dict | None: counters for the usage report, reset by the call;
#   text      optional: strings of this section may contain line breaks and tabs.
# A section name that is not in this table is ignored without being looked at.
_POLICY_SECTIONS = {
    "fleet": {
        "cap": "fleet1",
        "enabled": lambda s: s._fleet_on,
        "validate": _validate_fleet,
        "apply": lambda s, value: s._fleet_apply(value),
        "clear": lambda s: s._fleet_clear(),
        "usage": _fleet_usage,
    },
    "dlp": {
        "cap": _DLP_CAP,
        "enabled": lambda s: s._dlp_on,
        "validate": _validate_dlp,
        "apply": lambda s, value: s._dlp_apply(value),
        "clear": _dlp_clear,
        "usage": _dlp_usage,
    },
    "maze": {
        "cap": _MAZE_CAP,
        "enabled": lambda s: s._maze_on,
        "validate": _validate_maze,
        "apply": lambda s, value: s._maze_apply(value),
        "clear": _maze_clear,
        "usage": _maze_usage,
    },
    "chain": {
        "cap": _CHAIN_CAP,
        "enabled": lambda s: s._chain_on,
        "validate": _validate_chain,
        "apply": _chain_apply,
        "clear": _chain_clear,
    },
}


# The capabilities an engine of this release announces with a rule update when nothing is switched off, without the usage report.
POLICY_CAPS = ";".join([_POLICY_CAP] + [_h["cap"] for _h in _POLICY_SECTIONS.values()])


def inspect_policy(doc, signed: bool = False, now: int | None = None, rev: int | None = None, enabled=None) -> dict:
    """What a rules document says about plan and policy, and which parts of it pass the checks. Pure: nothing is applied.

    `signed` is whether the response signature was verified, `now` the time in Unix seconds, `rev` the policy revision
    already in use (a lower one is refused), `enabled` the section names to look at (default: all known).
    Returns {"state", "ent", "rev", "sections", "rejected"} with state one of
    "none" (no plan or policy in the document), "unsigned" (present but ignored), "absent" (plan only), "ok", or the
    reason the whole policy was refused: "bad_type" | "too_large" | "bad_rev" | "rev_rollback"."""
    out = {"state": "none", "ent": None, "rev": None, "sections": {}, "rejected": {}}
    if not isinstance(doc, dict):
        return out
    has_ent = "ent" in doc
    has_policy = "policy" in doc
    if not has_ent and not has_policy:
        return out
    if not signed:
        out["state"] = "unsigned"
        return out
    if now is None:
        now = int(time.time())
    if has_ent:
        ent = _check_ent(doc["ent"])
        if isinstance(ent, str):
            out["rejected"]["ent"] = ent
        else:
            out["ent"] = ent
    if not has_policy:
        out["state"] = "absent"
        return out
    policy = doc["policy"]
    if not isinstance(policy, dict):
        out["state"] = "bad_type"
        return out
    try:
        size = len(json.dumps(policy, separators=(",", ":"), ensure_ascii=False).encode("utf-8", "surrogatepass"))
    except Exception:
        size = _POLICY_MAX_BYTES + 1
    if size > _POLICY_MAX_BYTES:
        out["state"] = "too_large"
        return out
    got = _policy_int(policy.get("rev"), 0, _POLICY_MAX_INT)
    if got is None:
        out["state"] = "bad_rev"
        return out
    if rev is not None and got < rev:
        out["state"] = "rev_rollback"
        return out
    out["state"] = "ok"
    out["rev"] = got
    for name, handler in _POLICY_SECTIONS.items():
        if (enabled is not None and name not in enabled) or name not in policy:
            continue
        try:
            shape = _policy_shape_fault(policy[name], handler.get("text") is True)
            res = {"reason": shape} if shape else handler["validate"](policy[name], now)
        except Exception:
            res = {"reason": "error"}
        if isinstance(res, dict) and isinstance(res.get("reason"), str):
            out["rejected"][name] = res["reason"][:32]
        elif isinstance(res, dict) and "value" in res:
            out["sections"][name] = res["value"]
        else:
            out["rejected"][name] = "error"
    return out


def _registered_domain(host_header) -> str:
    """The registered domain of a Host header ('' for an address, a single label or anything that is not a host name).
    An approximation without a suffix list: the last two labels, or three under a country-code second-level suffix."""
    h = host_header if isinstance(host_header, str) else ""
    if not h or len(h) > 261 or h[0] == "[":
        return ""
    colon = h.rfind(":")
    if colon >= 0:
        h = h[:colon]
    h = h.lower()
    if h.endswith("."):
        h = h[:-1]
    if not h or len(h) > 253 or not _HOST_RX.fullmatch(h):
        return ""
    labels = h.split(".")
    if len(labels) < 2:
        return ""
    for label in labels:
        if not label or len(label) > 63:
            return ""
    tld = labels[-1]
    if not ("a" <= tld[0] <= "z"):
        return ""
    sld = labels[-2]
    three = len(labels) >= 3 and len(tld) == 2 and (sld in _PUBLIC_SLD or f"{sld}.{tld}" in _PUBLIC_SLD_CC)
    return ".".join(labels[-3:] if three else labels[-2:])


def _scrub_query_keys(query: str) -> list[str]:
    if not query:
        return []
    keys = []
    for part in query[:1024].split("&")[:16]:
        if "=" not in part[1:]:
            continue  # a bare `?value` is data, not a key name
        name = part.partition("=")[0].strip().lower()[:32]
        if _QKEY_RX.match(name) and sum(1 for ch in name if "0" <= ch <= "9") <= 3 and not _SECRET_QKEY_RX.search(name):
            keys.append(name)
    return keys


def _env_flag(name: str) -> bool:
    return (os.environ.get(name) or "").strip().lower() in ("1", "true", "on", "yes")


def _env_list(name: str) -> list[str]:
    return [x.strip() for x in (os.environ.get(name) or "").split(",") if x.strip()]


_RULES = ("canary", "quarantine", "blocklist", "ua", "decoy")


class Shield:
    """The zero-dependency Redme Shield engine."""

    def __init__(
        self,
        url: str = "",
        key_id: str = "",
        secret: str = "",
        *,
        mode: str = "enforce",
        mirage_mode: str = "deceive",
        refresh: float = 30.0,
        timeout: float = 1.5,
        trust_proxy: bool = True,
        trust_proxy_hops: int | None = None,
        extra_decoys: dict[str, str] | None = None,
        cache_path: str | None = None,
        disabled: bool = False,
        trusted_proxies: list[str] | None = None,
        client_ip_header: str | None = None,
        allow_paths: list[str] | None = None,
        allow_ips: list[str] | None = None,
        is_protected=None,
        on_event=None,
        logger=None,
        quarantine_ttl: float = 1800.0,
        lists_max_stale: float | None = None,
        require_signed_lists: bool | None = None,
        policy: str | None = None,
        fleet: str | None = None,
        usage: bool | None = None,
        dlp: str | None = None,
        dlp_allow_paths: list[str] | None = None,
        dlp_env: bool | None = None,
        dlp_no_store: bool = True,
        dlp_env_swap: bool | None = None,
        dlp_limits: dict | None = None,
        dlp_content_types: list[str] | None = None,
        maze: str | None = None,
        maze_limits: dict | None = None,
        chain: str | None = None,
        tailored: str | bool | None = None,
        test_token: str | None = None,
        bypass_token: str | None = None,
        telemetry_paths: str | None = None,
        seed: str | None = None,
        decoy_notice: str | None = None,
        block_response: dict | None = None,
        scanner_ua: str | None = None,
        headless_ua: str | None = None,
        never_paths: str | None = None,
        burst: str | None = None,
        burst_threshold: int = 120,
        quarantine_scope: str | None = None,
        quarantine_escalate: bool = False,
        quarantine_widen: str | None = None,
        mask_ips: bool = False,
        known_crawlers=None,
        exclude_crawlers: list[str] | None = None,
        allow_crawler_cidrs: list[str] | None = None,
        crawler_dns: bool | None = None,
        allow_crawler_domains: list[str] | None = None,
        crawler_dns_timeout: float = 0.3,
        crawler_dns_resolver=None,
        crawlers_file: str | None = None,
    ):
        self.base = (url or "https://redme.ai").rstrip("/")
        self.key_id = (key_id or "").strip()
        self._sec = (secret or "").strip()
        # Canary key. With REDME_SHIELD_SEED (or a pairing secret) every process of the installation derives the same
        # key, so a canary handed out by one worker is recognised by all of them and after a restart. Without either,
        # the key is random per process. The seed itself is never logged, reported or exposed through stats().
        seed_v = (seed if seed is not None else (os.environ.get("REDME_SHIELD_SEED") or "")).strip()
        self._seeded = len(seed_v) >= 16
        self._seed_ignored = bool(seed_v) and not self._seeded
        key_base = seed_v if self._seeded else self._sec
        self._ck = hmac.new(key_base.encode(), b"redme-shield/v1/canary", hashlib.sha256).digest() if key_base else secrets.token_bytes(32)
        _b = hmac.new(self._ck, b"prefix", hashlib.sha256).digest()
        _az, _an = "abcdefghijklmnopqrstuvwxyz", "abcdefghijklmnopqrstuvwxyz0123456789"
        self._pfx = _az[_b[0] % 26] + _an[_b[1] % 36] + _an[_b[2] % 36] + _an[_b[3] % 36]
        self._pfx_u = self._pfx + "_"
        self._lookalike_rx = re.compile(self._pfx + "(?:_|%5[fF])[0-9a-f]{32}")
        self._issued: dict[str, str] = {}
        br = block_response if isinstance(block_response, dict) else {}
        b_status = br.get("status")
        b_body = br.get("body", "Forbidden")
        self._forbidden = _decision(
            b_status if isinstance(b_status, int) and 400 <= b_status <= 599 else 403,
            str(br.get("content_type") or "text/plain; charset=utf-8")[:120],
            (b_body if isinstance(b_body, bytes) else str(b_body).encode("utf-8"))[:65536],
            _NO_STORE,
        )
        self._decoy_notice = re.sub(r"[^\x20-\x7e]", " ", decoy_notice if decoy_notice is not None else (os.environ.get("REDME_SHIELD_DECOY_NOTICE") or ""))[:200].strip()

        def _pick(v, env, allowed, dflt):
            x = (v if v is not None else (os.environ.get(env) or "")).strip().lower()
            return x if x in allowed else dflt

        self._scanner_ua = _pick(scanner_ua, "REDME_SHIELD_SCANNER_UA", ("off", "observe", "block"), "observe")
        self._headless_ua = _pick(headless_ua, "REDME_SHIELD_HEADLESS_UA", ("off", "observe", "block"), "observe")
        self._never_paths = _pick(never_paths, "REDME_SHIELD_NEVER_PATHS", ("off", "on"), "on") == "on"
        self._burst = _pick(burst, "REDME_SHIELD_BURST", ("off", "observe", "quarantine"), "observe")
        self._burst_threshold = max(10, min(100000, int(burst_threshold or 120)))
        self._ua_scope = _pick(quarantine_scope, "REDME_SHIELD_QUARANTINE_SCOPE", ("ip", "ip+ua"), "ip") == "ip+ua"
        self._escalate = bool(quarantine_escalate) or _env_flag("REDME_SHIELD_QUARANTINE_ESCALATE")
        # How far a quarantine of an IPv6 client grows when it holds more than one /64: "56" (default) to its /56
        # only, "48" to its /56 and then its /48, "off" not at all. Any other value is the default, and is said once.
        widen_raw = str(quarantine_widen if quarantine_widen is not None else (os.environ.get("REDME_SHIELD_QUARANTINE_WIDEN") or "")).strip().lower()
        self._widen = widen_raw if widen_raw in ("48", "56", "off") else "56"
        self._bad_widen = widen_raw if widen_raw and widen_raw not in ("48", "56", "off") else None
        self._mask_ips = bool(mask_ips) or _env_flag("REDME_SHIELD_MASK_IPS")
        self._strikes: dict[str, int] = {}
        self._scanner_seen: dict[str, float] = {}
        self._headless_seen: dict[str, float] = {}
        self._ua_sig: dict[str, str] = {}
        self._hl_sig: dict[str, str] = {}
        self._bursts: dict[str, list] = {}
        self._recent: list[dict] = []
        self._vis = {"qn": 0, "quarantined": [], "decoy": 0, "canary": 0, "seen": 0, "scanner": 0, "scanner_req": 0, "burst": 0, "refused": 0,
                     "tokens": 30.0, "refill": time.monotonic(), "suppressed": 0, "timer": None,
                     "b_canary": {"tokens": 10.0, "refill": time.monotonic()}, "b_quarantine": {"tokens": 10.0, "refill": time.monotonic()},
                     "b_crawler": {"tokens": 10.0, "refill": time.monotonic()}, "crawler": 0}
        self._cv = {"scanner_ua": 0, "headless_ua": 0, "bursts": 0, "canary_seen": 0, "decoy_browser": 0}
        # Emergency switch: REDME_SHIELD_DISABLED=1 turns the middleware into a pass-through (no rules, no network).
        self.disabled = bool(disabled) or _env_flag("REDME_SHIELD_DISABLED")
        self.cloud_enabled = bool(self.base and self.key_id and self._sec) and not self.disabled
        self.mode = mode if mode in ("observe", "enforce") else "enforce"
        self.mirage_mode = mirage_mode if mirage_mode in ("off", "observe", "deceive") else "deceive"
        self.refresh = max(10.0, float(refresh))
        self.timeout = max(0.2, min(5.0, float(timeout)))
        self.trust_proxy = bool(trust_proxy)
        hops_raw = trust_proxy_hops if trust_proxy_hops is not None else (os.environ.get("REDME_SHIELD_TRUST_PROXY_HOPS") or None)
        try:
            self.trust_proxy_hops = max(1, min(16, int(hops_raw or 1)))
        except (TypeError, ValueError):
            self.trust_proxy_hops = 1
        proxies = trusted_proxies if trusted_proxies is not None else _env_list("REDME_SHIELD_TRUSTED_PROXIES")
        self._trusted_proxies = _build_ip_set([p for p in proxies if p not in ("private", "loopback")]) if proxies else None
        self._trust_private_peers = (not proxies) or "private" in proxies or "loopback" in proxies
        self._tp_has_ranges = bool(self._trusted_proxies is not None and len(self._trusted_proxies) > 0)
        self._obs = {"single": 0, "chain": 0, "first": 0.0, "distinct": set(), "cdn": False, "done": False}
        self._path_words = (telemetry_paths if telemetry_paths is not None else (os.environ.get("REDME_SHIELD_TELEMETRY_PATHS") or "")).strip().lower() != "shape"
        self._bad_mode = mode if mode not in ("observe", "enforce") else None
        self.client_ip_header = (client_ip_header if client_ip_header is not None else (os.environ.get("REDME_SHIELD_CLIENT_IP_HEADER") or "")).strip().lower()[:64]
        # "Explicit" = the operator told us the proxy topology. Only then is a forwarded address trusted outright.
        self._explicit_proxy = bool(self._trusted_proxies is not None or self.client_ip_header or hops_raw is not None)
        self.quarantine_ttl = max(10.0, min(86400.0, float(quarantine_ttl or 1800.0)))
        if lists_max_stale is None:
            env_stale = os.environ.get("REDME_SHIELD_LISTS_MAX_STALE_MS")
            lists_max_stale = (float(env_stale) / 1000.0) if env_stale else 86400.0
        self.lists_max_stale = max(0.0, float(lists_max_stale))
        # Rules documents must be signed unless the operator switches that off (`require_signed_lists=False`, or
        # REDME_SHIELD_REQUIRE_SIGNED_LISTS set to an off word): an unsigned document is then taken as in 6.4.0.
        self.require_signed_lists = require_signed_lists is not False and (os.environ.get("REDME_SHIELD_REQUIRE_SIGNED_LISTS") or "").strip().lower() not in _OFF_WORDS
        self.cache_path = cache_path or None  # where the last received lists are kept between restarts
        self.extra_decoys = {k.lower(): str(v) for k, v in (extra_decoys or {}).items() if k.startswith("/")}
        ap = allow_paths if allow_paths is not None else _env_list("REDME_SHIELD_ALLOW_PATHS")
        self._allow_paths = tuple(p.lower() for p in ap if isinstance(p, str) and p.startswith("/"))[:64]
        self._allow_ips = _build_ip_set(allow_ips if allow_ips is not None else _env_list("REDME_SHIELD_ALLOW_IPS"))
        self._is_protected = is_protected if callable(is_protected) else None
        self._on_event = on_event if callable(on_event) else None
        self._logger = logger if callable(logger) else None
        self._quiet = _env_flag("REDME_SHIELD_QUIET")
        tt = test_token if test_token is not None else (os.environ.get("REDME_SHIELD_TEST_TOKEN") or "")
        self._test_digest = hashlib.sha256(tt.encode()).digest() if len(tt) >= 16 else None
        bt = (bypass_token if bypass_token is not None else (os.environ.get("REDME_SHIELD_BYPASS_TOKEN") or "")).strip()
        self._bypass_digest = hashlib.sha256(bt.encode()).digest() if len(bt) >= 16 else None

        self._lock = threading.Lock()
        self._lists = _compile_lists({})
        self._disposable = set()  # host names of throw-away mailbox providers, from the paired lists
        self._local_quarantine: dict[str, float] = {}
        self._scoped_quarantine: dict[str, float] = {}
        # Quarantines of a whole /56 or /48 (see _quarantine_ip). Not counted anywhere; looked at only while not empty.
        self._wide_quarantine: dict[str, float] = {}
        self._q_sub: dict[str, int] = {}
        self._q_swept = float("-inf")
        self._logged_at: dict[str, float] = {}
        self._etag: str | None = None
        self._q: queue.Queue = queue.Queue(maxsize=256)
        self._pending_probes: dict[str, dict] = {}
        self._world: dict | None = None
        self.last_error = None  # text of the most recent background failure, for diagnostics
        self.last_refresh: float = 0.0
        self._sbom_sent_at: float = 0.0
        self._started = time.monotonic()
        self._cloud = {"state": "starting" if self.cloud_enabled else "off", "fails": 0, "paused_until": 0.0, "last_ok": 0.0,
                       "lists_ok": 0.0, "lists_expired": False, "next_refresh": 0.0, "signed_lists": False, "skew_s": None,
                       "signed_at": 0.0, "recheck_s": (45 + random.random() * 30) * 60}
        self._ev_tokens = 20.0
        self._ev_refill = time.monotonic()
        self._ev_seen: dict[str, float] = {}
        self._c = {"requests": 0, "passed": 0, "blocked": 0, "deceived": 0, "would_block": 0, "likely_legit": 0,
                   "protected_hits": 0, "allowlisted": 0, "tests": 0, "dropped_events": 0, "sample_n": 0}
        self._by_rule = dict.fromkeys(_RULES, 0)
        self._would_by_rule = dict.fromkeys(_RULES, 0)
        self._top_paths: dict[str, int] = {}
        self._samples = [0.0] * 512
        self._warned: set[str] = set()
        self._proxy_seen: dict[str, set] = {}
        raw_sbom = (os.environ.get("REDME_SHIELD_SBOM") or "1").strip().lower()
        self._sbom_enabled: bool = raw_sbom not in ("0", "false", "off", "no")
        # Signed policy (see _POLICY_SECTIONS). REDME_SHIELD_POLICY=off ignores plan and policy altogether;
        # REDME_SHIELD_FLEET=off ignores the addresses other servers of the workspace quarantined; REDME_SHIELD_USAGE=0
        # sends no request totals.

        def _is_off(v, env: str) -> bool:
            return str(v if v is not None else (os.environ.get(env) or "")).strip().lower() in _OFF_WORDS

        self._fleet: dict[str, float] = {}
        self._fleet_n = {"refused": 0, "window": 0}
        policy_on = self.cloud_enabled and not _is_off(policy, "REDME_SHIELD_POLICY")
        scope_ua = (quarantine_scope if quarantine_scope is not None else (os.environ.get("REDME_SHIELD_QUARANTINE_SCOPE") or "")).strip().lower() == "ip+ua"
        # Shared quarantine names an address only. Where local quarantine was narrowed to address + User-Agent, it stays off.
        self._fleet_on = policy_on and not scope_ua and not _is_off(fleet, "REDME_SHIELD_FLEET")
        # Response check (see _DlpEngine): off unless switched on here. dlp="detect" counts, dlp="swap" also replaces;
        # a policy can lower this, never raise it. `dlp_allow_paths` are paths whose responses are never looked at
        # (a page that shows a user their own new key, for instance). `dlp_env` adds the secrets found in this
        # process's environment to what is looked for. `dlp_no_store=False` leaves the caching headers of a response
        # alone when a value in it was replaced.
        want = (dlp if dlp is not None else (os.environ.get("REDME_SHIELD_DLP") or "")).strip().lower()
        self._dlp_cap = want if want in _DLP_MODES else "off"
        self._dlp_on = policy_on and self._dlp_cap != "off"
        self._dlp_allow = [p.lower() for p in (dlp_allow_paths if dlp_allow_paths is not None else _env_list("REDME_SHIELD_DLP_ALLOW_PATHS")) if isinstance(p, str) and p.startswith("/")][:64]
        self._dlp_no_store = dlp_no_store is not False
        # `dlp_limits` lowers or raises what one response may cost, each within its fixed maximum (_DLP_LIMITS);
        # `dlp_content_types` adds kinds of content that a policy may name.
        given = dlp_limits if isinstance(dlp_limits, dict) else {}
        self._dlp_local: dict = {}
        for _k, (_lo, _hi, _dflt) in _DLP_LIMITS.items():
            _raw = given.get(_k)
            if _raw is None:
                _e = (os.environ.get("REDME_SHIELD_" + ("DLP_BUDGET_US" if _k == "budget_us" else "DLP_MAX_SCAN")) or "").strip()
                _raw = int(_e) if re.fullmatch(r"[0-9]{1,12}", _e) else None
            _v = _policy_int(_raw, _lo, _POLICY_MAX_INT)
            self._dlp_local[_k] = min(_v, _hi) if _v is not None else _dflt
        _more = dlp_content_types if dlp_content_types is not None else _env_list("REDME_SHIELD_DLP_CONTENT_TYPES")
        self._dlp_ct_may = _DLP_CT_MAY + tuple([x for x in _more if isinstance(x, str) and _DLP_CT_RX.fullmatch(x)][:16])
        # `dlp_env`: the names of environment variables whose values are looked for as well. They are named one by
        # one; "all of them" is not taken (a public key in the environment would be treated as a secret). A value found
        # this way is counted; it is replaced only with `dlp_env_swap` on top of dlp="swap".
        _env_names, self._dlp_env_all = _dlp_env_names((os.environ.get("REDME_SHIELD_DLP_ENV") or "") if dlp_env is None else ("" if dlp_env is False else dlp_env))
        self._dlp_env_swap = _env_flag("REDME_SHIELD_DLP_ENV_SWAP") if dlp_env_swap is None else dlp_env_swap is True
        self._dlp_vault = _DlpVault(os.environ, (self._sec, seed_v), _env_names) if (self._dlp_on and _env_names) else None
        if self._dlp_cap != "off" and not self._dlp_on:
            self._log("warn", "dlp_unpaired", f"REDME_SHIELD_DLP / dlp={self._dlp_cap} is set, but this engine is not paired (or REDME_SHIELD_POLICY is off). The response check works only with the policy of a paired workspace: responses are not looked at.")
        if self._dlp_on and self._dlp_env_all:
            self._log("warn", "dlp_env_names", "REDME_SHIELD_DLP_ENV / dlp_env must name the environment variables to look for (for example STRIPE_SECRET_KEY,DATABASE_PASSWORD). \"All of them\" is not taken, so no environment value is looked for.")
        if self._dlp_vault is not None and self._dlp_vault.refused:
            self._log("warn", "dlp_env_public", f"{self._dlp_vault.refused} of the variables named in REDME_SHIELD_DLP_ENV / dlp_env look public or are not secrets (a publishable or site key, an id, a name, an address) and are not looked for.")
        self._dlp: _DlpEngine | None = None
        self._dlp_key: bytes | None = None
        self._dlp_n: dict = {"scanned": 0, "hits": 0, "swapped": 0, "untracked": 0, "masked": 0, "partial": 0,
                             "skipped": {"budget": 0, "binary": 0, "size": 0, "error": 0, "encoded": 0}, "by_class": {}, "win": {"scanned": 0, "hits": 0, "swapped": 0, "skipped_budget": 0}}
        self._dlp_seen: dict = {}
        # Follow-up pages (see _maze_render): off unless switched on here. maze="observe" only counts the requests
        # that would have been answered, maze="on" answers them; a policy can lower this, never raise it.
        # `maze_limits` lowers or raises single limits, each within its fixed maximum (_MAZE_LIMITS). Where quarantine
        # is narrowed to address + User-Agent nobody qualifies, so it stays off.
        want = (maze if maze is not None else (os.environ.get("REDME_SHIELD_MAZE") or "")).strip().lower()
        self._maze_cap = want if want in _MAZE_MODES else "off"
        self._maze_on = policy_on and self._maze_cap != "off" and not scope_ua
        given = maze_limits if isinstance(maze_limits, dict) else {}
        self._maze_local: dict = {}
        for _k, (_lo, _hi, _dflt) in _MAZE_LIMITS.items():
            _v = _policy_int(given.get(_k), _lo, _POLICY_MAX_INT)
            self._maze_local[_k] = min(_v, _hi) if _v is not None else _dflt
        self._maze: dict | None = None
        self._mz: dict = {"active": 0, "served": 0, "bytes": 0, "refused": 0, "observed": 0, "rotated": 0, "sess": {}, "per_ip": {},
                          "minute": [0.0, 0], "second": [0.0, 0], "told": {}, "tokens": 10.0, "refill": 0.0,
                          "win": {"served": 0, "bytes": 0, "refused_cap": 0}}
        # What signup_risk() remembers: keyed hashes, newest last.
        self._signup_lock = threading.Lock()
        self._signup_clock = time.time    # Unix seconds; the tests set it
        self._signup_nets: dict[str, list] = {}
        self._signup_counters: dict[str, list] = {}
        self._mz_clock = time.monotonic   # seconds, monotonic
        self._mz_wall = time.time         # Unix seconds
        self._mz_stack = "python"
        # Reports that tie addresses together (see callback_host and the `chain` section): which address a returned
        # canary had been given to, and the call-back host in an attack request. REDME_SHIELD_CHAIN=off switches it off.
        self._chain_on = policy_on and not _is_off(chain, "REDME_SHIELD_CHAIN")
        self._chain: dict | None = None
        self._chain_n = {"callbacks": 0}
        self._pol: dict = {"on": policy_on, "enabled": [], "rev": None, "seq": None, "ok_at": 0.0, "confirmable": False, "ent": None,
                           "applied": [], "rejected": {}, "refresh": 0.0}
        caps = []
        if policy_on:
            caps.append(_POLICY_CAP)
            for _name, _handler in _POLICY_SECTIONS.items():
                if _handler["enabled"](self):
                    self._pol["enabled"].append(_name)
                    caps.append(_handler["cap"])
        usage_on = self.cloud_enabled and not _is_off("off" if usage is False else ("" if usage is True else usage), "REDME_SHIELD_USAGE")
        if usage_on:
            caps.append(_USAGE_CAP)
        # Paths the rule server tailors to this workspace (see _compile_tailored). REDME_SHIELD_TAILORED=off: the key
        # is not read and not announced.
        self._tailored_on = policy_on and not _is_off("off" if tailored is False else ("" if tailored is True else tailored), "REDME_SHIELD_TAILORED")
        if self._tailored_on:
            caps.append(_TAILORED_CAP)
        self._tailored_n = {"observed": 0, "dropped": 0}
        self._caps = ";".join(caps)
        # Request totals for the paired console: a count of requests and of distinct site names, never the names.
        self._use: dict = {"on": usage_on, "inst": secrets.token_hex(16) if usage_on else "", "from": int(time.time()), "base": 0, "skipped": 0,
                           "hosts": set(), "seen": set(), "next_at": time.monotonic() + (0.2 + random.random() * 0.8) * _USAGE_EVERY_S, "sent": 0}
        # Known crawlers: on unless switched off (known_crawlers="off" / REDME_SHIELD_CRAWLERS=off).
        kc = known_crawlers if known_crawlers is not None else (os.environ.get("REDME_SHIELD_CRAWLERS") or "")
        kc_off = kc is False or str(kc).strip().lower() in ("off", "0", "false", "no")

        def _ids(v) -> list:
            return [x for x in (str(i).strip().lower() for i in (v if isinstance(v, (list, tuple)) else [])) if x][:64]

        custom = _build_ip_set(allow_crawler_cidrs if allow_crawler_cidrs is not None else _env_list("REDME_SHIELD_CRAWLER_CIDRS"))
        self._crw_lock = threading.Lock()
        self._crw: dict = {
            "on": not kc_off and not self.disabled,
            "skip": set(_ids(exclude_crawlers if exclude_crawlers is not None else _env_list("REDME_SHIELD_CRAWLERS_EXCLUDE"))),
            "custom": custom if len(custom) else None,
            "lists": None, "table": None, "source": "builtin", "updated": _CRAWLER_SPEC["date"],
            "passed": 0, "by_rule": {}, "by_crawler": {}, "seen": {}, "dns": None,
        }
        # DNS verification is opt-in: crawler_dns=True / REDME_SHIELD_CRAWLER_DNS=on, or naming a domain of your own.
        domains = _ids(allow_crawler_domains if allow_crawler_domains is not None else _env_list("REDME_SHIELD_CRAWLER_DOMAINS"))
        want_dns = crawler_dns if crawler_dns is not None else (True if _env_flag("REDME_SHIELD_CRAWLER_DNS") else None)
        suffixes: dict = {}  # suffix -> [(id, pre)]: a name under the suffix (and, with `pre`, of that form) is operator `id`

        def _add_rule(sfx: str, op: str, pre: str) -> None:
            rules = suffixes.setdefault(sfx, [])
            if (op, pre) not in rules:
                rules.append((op, pre))

        for sfx, op, pre in _CRAWLER_SPEC["dns"]:
            if op not in self._crw["skip"]:
                _add_rule(sfx, op, pre)
        refused = []
        named = 0
        for raw_d in domains:
            dom = raw_d.rstrip(".")
            if dom.startswith("*."):
                dom = dom[2:]
            dom = dom.lstrip(".")
            why = _crawler_domain_fault(dom)
            if why:
                refused.append(f'"{raw_d[:60]}" ({why})')
            else:
                named += 1
                if dom not in suffixes:
                    _add_rule(dom, dom, "")
        if self._crw["on"] and (want_dns is True or (want_dns is None and named > 0)):
            try:
                dns_wait = max(0.05, min(2.0, float(crawler_dns_timeout or 0.3)))
            except (TypeError, ValueError):
                dns_wait = 0.3
            usable = crawler_dns_resolver is not None and callable(getattr(crawler_dns_resolver, "reverse", None)) and callable(getattr(crawler_dns_resolver, "resolve", None))
            self._crw["dns"] = {
                "suffixes": suffixes, "cache": {}, "flying": {}, "tokens": 20.0, "refill": time.monotonic(), "timeout": dns_wait,
                "resolver": crawler_dns_resolver if usable else _SystemResolver, "refused": refused[:8], "blocks": {}, "slow": {},
                "n": {"lookups": 0, "verified": 0, "unverified": 0, "failed": 0, "skipped": 0},
            }
        if self._crw["on"] and refused:
            self._log("warn", "crawler_domain_refused", f"Configuration error in allow_crawler_domains: ignored {'; '.join(refused)}. No crawler is recognised through an ignored entry. Use a domain you control, or the domain of a crawler operator that documents its host names.")
        c_file = (crawlers_file if crawlers_file is not None else (os.environ.get("REDME_SHIELD_CRAWLERS_FILE") or "")).strip()
        if self._crw["on"] and c_file:
            try:
                if not os.path.isfile(c_file) or os.path.getsize(c_file) > 2 * _CRAWLER_MAX_BYTES:
                    raise ValueError("not a regular file under 2 MB")
                with open(c_file, "r", encoding="utf-8") as fh:
                    c_rep = self.load_crawler_ranges(json.load(fh), "file")
                if not c_rep["updated"]:
                    raise ValueError(next(iter(c_rep["kept"].values()), "no operator list in it"))
                if c_rep["kept"]:
                    first = next(iter(c_rep["kept"]))
                    self._log("warn", "crawlers_file_partial", f"Crawler ranges file: the built-in list was kept for {', '.join(list(c_rep['kept'])[:8])} ({str(c_rep['kept'][first])[:80]}).")
            except Exception as e:  # noqa: BLE001 - a bad file must never stop the app
                self._log("warn", "crawlers_file", f"The crawler ranges file could not be used ({(str(e) or type(e).__name__)[:80]}); the built-in snapshot of {_CRAWLER_SPEC['date']} stays in effect.")

        if self._bad_mode is not None:
            self._log("warn", "bad_mode", f'Unknown mode "{str(self._bad_mode)[:20]}" (expected "observe" or "enforce"); running in enforce mode.')
        if self._bad_widen is not None:
            self._log("warn", "bad_quarantine_widen", f'Unknown quarantine_widen / REDME_SHIELD_QUARANTINE_WIDEN "{_cli_printable(self._bad_widen, 20)}" (expected "48", "56" or "off"); using "56".')
        # Settings that are only safe when the origin cannot be reached except through the declared proxy: say so
        # once at start, also when they were given in code (doctor only sees environment variables).
        if self.client_ip_header and not self._tp_has_ranges:
            self._log("warn", "header_no_ranges", f"client_ip_header={self.client_ip_header} is set without proxy ranges in trusted_proxies: the header is accepted from any private-address peer. This is safe only if your proxy overwrites that header and nothing else can reach the app; otherwise whoever reaches the proxy can name any address as the client. Declare the proxy/CDN ranges in trusted_proxies.")
        if self._explicit_proxy and self._trusted_proxies is None and self.trust_proxy_hops >= 2:
            self._log("warn", "hops_multi", f"trust_proxy_hops={self.trust_proxy_hops} assumes every request passed all {self.trust_proxy_hops} proxies. Anyone who can connect to the last proxy directly can forge the client address (and get a third party quarantined). Let only your CDN reach the origin, or declare its ranges in trusted_proxies instead.")
        if self._seed_ignored:
            self._log("warn", "seed_short", "REDME_SHIELD_SEED is shorter than 16 characters and was ignored.")
        if not self._seeded and not self._sec and not self.disabled:
            self._log("warn", "no_seed", "REDME_SHIELD_SEED is not set: canary tokens are tied to this process, so a token handed out by one worker or before a restart is not recognised by another. Run `npx redme-shield init` (it writes a seed to .env) or set REDME_SHIELD_SEED to a random string of 32+ characters, the same for every instance.")
        if self.disabled:
            self._log("warn", "disabled", "REDME_SHIELD_DISABLED is set: every request passes through untouched.")
        if self.cache_path and self.cloud_enabled:
            self._cache_load()

        if self.cloud_enabled:
            for target in (self._refresh_loop, self._event_loop, self._probe_loop):
                t = threading.Thread(target=target, daemon=True)
                t.start()

    @classmethod
    def from_env(cls, **overrides) -> "Shield":
        env_mode = (os.environ.get("REDME_SHIELD_MODE") or "").strip().lower()
        env_mirage = (os.environ.get("REDME_SHIELD_MIRAGE") or "").strip().lower()
        if env_mode and "mode" not in overrides:
            overrides["mode"] = env_mode
        if env_mirage and "mirage_mode" not in overrides:
            overrides["mirage_mode"] = env_mirage
        return cls(
            url=os.environ.get("REDME_SHIELD_URL") or "https://redme.ai",
            key_id=os.environ.get("REDME_SHIELD_KEY_ID") or "",
            secret=os.environ.get("REDME_SHIELD_SECRET") or "",
            cache_path=os.environ.get("REDME_SHIELD_CACHE") or overrides.pop("cache_path", None),
            **overrides,
        )

    # ---- local notifications -------------------------------------------------------------------------------------

    def _log(self, level: str, code: str, msg: str, every: float = 0.0) -> None:
        """One line per code for the life of the process, or with `every`, at most one in that many seconds."""
        if every:
            now = time.monotonic()
            last = self._logged_at.get(code)
            if last is not None and now - last < every:
                return
            self._logged_at[code] = now
        elif code in self._warned:
            return
        else:
            self._warned.add(code)
        self._notify({"type": "log", "level": level, "code": code, "message": msg})
        if self._quiet:
            return
        try:
            if self._logger:
                self._logger(level, f"[redme-shield] {msg}", {"code": code})
            else:
                sys.stderr.write(f"[redme-shield] {msg}\n")
        except Exception:
            pass

    def _notify(self, evt: dict) -> None:
        if self._on_event is None:
            return
        try:
            self._on_event(evt)
        except Exception:
            pass

    # ---- canaries ------------------------------------------------------------------------------------------------

    def _h(self, label: str) -> str:
        return hmac.new(self._ck, label.encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()

    def _issue(self, nonce: str, ip: str) -> None:
        """Remembers which address a canary was given to (4096 entries; the oldest goes first). Decoys are served from
        several threads, so the table is changed under the lock, like the other tables of this engine."""
        with self._lock:
            if len(self._issued) >= 4096:
                self._issued.pop(next(iter(self._issued)), None)
            self._issued[nonce] = ip

    def _token(self, ip: str, path: str) -> str:
        """A canary is `<prefix>_<nonce><mac>`: the prefix and the MAC key come from the seed (different for every
        installation), the nonce from the requester and the path (so each requester gets its own stable value, and
        the token says nothing about when it was issued)."""
        # While the `chain` section is in force a canary also says who it was given to (see _canary_for).
        if self._chain is not None and ip:
            return self._canary_for(ip, "1" if path == "dlp" else "0", self._h(f"n|{ip}|{path}")[:3])
        nonce = self._h(f"n|{ip}|{path}")[:12]
        if ip:
            self._issue(nonce, ip)
        # A canary put into a response in place of a real value is signed under a label of its own, so that every
        # worker can tell, when it comes back, that it is one of those (reported as `kind: "dlp"`).
        return self._pfx_u + nonce + self._h(f"{'md' if path == 'dlp' else 'm'}|{nonce}")[:20]

    def _orig(self, ip: str) -> str:
        """The mark of an address: the first 8 characters of a keyed hash. It says "the same address as before" to
        this installation and nothing to anyone else."""
        return self._h("o|" + ip)[:8]

    def _canary_for(self, ip: str, kind: str, x3: str) -> str:
        """The second canary form, `<prefix>_<mark of the address it is given to><kind><3 characters><mac>`: any
        worker that shares the seed can tell who received it without a table. Kinds: 0 decoy, 1 replaced value,
        2 follow-up page."""
        nonce = self._orig(ip) + kind + x3
        # (The canaries of follow-up pages are many, and each names its receiver itself: they are not put into the table.)
        if kind != "2":
            self._issue(nonce, ip)
        return self._pfx_u + nonce + self._h("m2|" + nonce)[:20]

    def mint_canary(self, ip: str | None, kind: str = "env") -> str:
        a = _parse_ip(ip)
        return self._token(str(a) if a is not None else "", (kind or "env").lower()[:64])

    def plant_canary(self, label: str, kind: str = "key") -> str:
        """A canary to plant in your own data: `<prefix>_<nonce><mac><kind and label, masked, in hex>` (an API key
        gets `sk_` in front). It is derived from the seed and the label alone, so the same label gives the same value
        on every worker and after a restart, and nothing has to be stored for it to be recognised. Raises ValueError
        on a label that is not 1 to 24 characters of a-z, 0-9, `_`, `.`, `-`, and RuntimeError on an engine without a
        seed."""
        name = label if isinstance(label, str) else ""
        k = _PLANTED_KINDS.get(kind, "") if isinstance(kind, str) else ""
        if not _PLANTED_LABEL_RX.match(name):
            raise ValueError('plant_canary: the label must be 1 to 24 characters of a-z, 0-9, "_", "." and "-", starting with a letter or a digit')
        if not k:
            raise ValueError("plant_canary: the kind must be one of key, bearer, session, reset")
        if not self._seeded and not self._sec:
            # Without a seed (or a pairing secret) the key is random per process: no other worker would know the value.
            raise RuntimeError("plant_canary: REDME_SHIELD_SEED is not set, so a planted canary would not be recognised by another worker or after "
                               "a restart. Set the seed first (`python -m redme_shield init --offline` writes one).")
        plain = (k + name).encode("latin1")
        nonce = self._h(f"pn|{k}{name}")[:12]
        # The name is not readable in the value: it is mixed with bytes only this installation can derive.
        pad = bytes.fromhex(self._h(f"px|{nonce}"))
        tail = bytes(b ^ pad[i] for i, b in enumerate(plain)).hex()
        return ("sk_" if k == "k" else "") + self._pfx_u + nonce + self._h(f"mp|{nonce}")[:20] + tail

    def _planted_label(self, nonce: str, rest: str) -> str:
        """The label of a planted canary, read from what follows it. '' when that is not the name it was made with."""
        m = _PLANTED_TAIL_RX.match(rest)
        if m is None:
            return ""
        pad = bytes.fromhex(self._h(f"px|{nonce}"))
        text = bytes(b ^ pad[i] for i, b in enumerate(bytes.fromhex(m.group(0)))).decode("latin1")
        if text[0] not in "kbsr" or not _PLANTED_LABEL_RX.match(text[1:]):
            return ""
        return text[1:] if hmac.compare_digest(self._h(f"pn|{text}")[:12], nonce) else ""

    def _canary_in(self, text: str, budget: list | None = None) -> str:
        """Searched for by position: every `<prefix>_` occurrence (up to 32 within the first 64 KB) is checked.
        Returns the nonce of a valid token, or ''. The nonce has 12 characters and may be followed by one more:
        `d` a token that replaced a value in a response; `o`, `p`, `z` a token of the second form (it starts with the
        mark of the address it was given to) from a decoy, a replaced value, a follow-up page; `t` a planted canary
        (see plant_canary), followed by its label when the label is intact."""
        t = text[:_CANARY_SCAN_BYTES] if len(text) > _CANARY_SCAN_BYTES else text
        pu = self._pfx_u
        i = t.find(pu)
        if budget is None:
            budget = [_CANARY_MAX_WINDOWS, None]
        while i >= 0 and budget[0] > 0:
            body = t[i + 5:i + 37]
            shaped = len(body) == 32 and _HEX32_RX.match(body) is not None
            # A request has one budget for candidates in the form of a canary (each costs keyed hashes) and one for
            # places where only the prefix stands (each costs a comparison).
            if shaped or budget[1] is None:
                budget[0] -= 1
            else:
                budget[1] -= 1
                if budget[1] <= 0:
                    break
            if shaped:
                nonce = body[:12]
                if hmac.compare_digest(body[12:], self._h(f"m|{nonce}")[:20]):
                    return nonce
                if hmac.compare_digest(body[12:], self._h(f"md|{nonce}")[:20]):
                    return nonce + "d"
                if hmac.compare_digest(body[12:], self._h(f"m2|{nonce}")[:20]):
                    return nonce + ("p" if nonce[8] == "1" else "z" if nonce[8] == "2" else "o")
                if hmac.compare_digest(body[12:], self._h(f"mp|{nonce}")[:20]):
                    return nonce + "t" + self._planted_label(nonce, t[i + 37:i + 87])
            i = t.find(pu, i + 5)
        return ""

    def verify_canary(self, token: str) -> bool:
        return self._canary_in(token or "") != ""

    def _look(self, v: str, budget: list) -> str:
        if self._pfx not in v:
            return ""
        if len(v) > _CANARY_SCAN_BYTES:
            v = v[:_CANARY_SCAN_BYTES]
        if budget[0] <= 0 or budget[1] <= 0:
            # The budget was spent on an earlier value. This one counts only when it holds a complete look-alike
            # (prefix, `_`, 32 hex characters); the four characters of the prefix alone can stand in any value.
            return _CANARY_STUFFED if self._lookalike_rx.search(v) else ""
        hit = self._canary_in(v, budget)
        if not hit and budget[0] > 0 and "%5" in v:
            hit = self._canary_in(_PCT5F_RX.sub("_", v), budget)
        # The budget is spent: the request holds eight values in the exact form of this installation's canaries that
        # are none, or its canary prefix hundreds of times. Nothing ordinary looks like that. It counts as a canary,
        # so that filling a request with look-alikes does not hide a real one behind them.
        if not hit and (budget[0] <= 0 or budget[1] <= 0):
            hit = _CANARY_STUFFED
        return hit

    def _scanner_sig(self, ua: str) -> str:
        """Which scanner signature a User-Agent carries ('' = none). Remembered per distinct string (bounded)."""
        sig = self._ua_sig.get(ua)
        if sig is None:
            m = _SCANNER_UA_RX.search(ua)
            sig = m.group(0).lower() if m else ""
            if len(self._ua_sig) >= 1024:
                self._ua_sig.clear()
            if len(ua) <= 512:
                self._ua_sig[ua] = sig
        return sig

    def _headless_sig(self, ua: str) -> str:
        """Which headless browser signature a User-Agent carries ('' = none). Remembered per distinct string (bounded)."""
        sig = self._hl_sig.get(ua)
        if sig is None:
            m = _HEADLESS_UA_RX.search(ua)
            sig = m.group(0).lower() if m else ""
            if len(self._hl_sig) >= 1024:
                self._hl_sig.clear()
            if len(ua) <= 512:
                self._hl_sig[ua] = sig
        return sig

    def _is_bypass(self, hdr: dict) -> bool:
        if self._bypass_digest is None:
            return False
        return _verify_bypass_token(hdr.get("x-redme-shield-bypass"), self._bypass_digest)

    def _find_canary(self, hdr: dict, query: str, path: str):
        """Where a replayed canary can arrive, and what it proves. Returns None or (nonce, where).

        where "credential": a header a client fills on purpose (Authorization, Proxy-Authorization, X-Api-Key and
        other headers whose name says key / token / secret / auth / password / credential). Only this quarantines
        the caller. The URL, Referer, another header, or a credential header in a request a browser assembled
        (Sec-Fetch-Site or Origin in the form a browser writes them; Upgrade-Insecure-Requests: 1 too, but for a
        Basic credential only, which a page can put into an address) can be filled by a page on another site
        through a visitor's browser (an image link is enough), so the caller may be a victim: the request is refused
        and reported (`canary_seen`), the address is not quarantined. A canary in a Cookie is reported and nothing else: a cookie can be planted
        in a visitor's browser and would then be sent with every request, so refusing it would lock that visitor
        out until the cookie is gone."""
        pfx = self._pfx
        # One budget for the whole request: a request stuffed with look-alike tokens costs a fixed number of checks.
        budget = [_CANARY_MAX_CHECKS, _CANARY_MAX_PREFIXES]
        weak = None
        cookie = None
        n = 0
        for k, v in hdr.items():
            # Past the first headers only those that hold a credential are still looked at, so that a real canary
            # cannot be pushed out of sight with a row of other headers. The two budgets above bound the work either way.
            n += 1
            if n > _CANARY_MAX_HEADERS and not _CREDENTIAL_HEADER_RX.search(k):
                continue
            if len(v) < 37:
                continue
            hit = self._look(v, budget) if pfx in v else ""
            # An Authorization header can come as several credentials: several lines, or one line divided by commas.
            parts = [x.strip() for x in v.split(",", 8)] if (k == "authorization" or k == "proxy-authorization") and len(v) <= 2048 else None
            if not hit and parts is not None:
                for part in parts[:8]:
                    if not _BASIC_RX.match(part):
                        continue
                    try:
                        dec = base64.b64decode(part[6:].strip() + "===", validate=False).decode("latin1")
                    except Exception:
                        dec = ""
                    hit = self._look(dec, budget) if dec else ""
                    if hit:
                        break
            if not hit:
                continue
            if _CREDENTIAL_HEADER_RX.search(k) and k != "cookie" and k != "set-cookie":
                # Upgrade-Insecure-Requests counts for a Basic credential only (see _sent_by_browser): a header that
                # holds anything besides Basic credentials was not written by a page load.
                basic = parts is not None and len(parts) <= 8 and all(_BASIC_RX.match(x) for x in parts)
                return (hit, "browser" if _sent_by_browser(hdr, basic) else "credential")
            if k == "cookie":
                cookie = (hit, "cookie")
            elif weak is None:
                weak = (hit, "referer" if k == "referer" else "header")
        if weak is not None:
            return weak
        if (query and pfx in query) or pfx in path:
            hit = self._look(query, budget) or self._look(path, budget)
            if hit:
                return (hit, "url")
        return cookie

    def _q_dec(self, name: str) -> None:
        n = self._q_sub.get(name)
        if n is None:
            return
        if n > 1:
            self._q_sub[name] = n - 1
        else:
            self._q_sub.pop(name, None)

    def _q_delete(self, store: dict, key: str) -> None:
        if store.pop(key, None) is None:
            return
        if store is self._local_quarantine:
            sub = _q_net(key)
            if not sub:
                return
            self._q_dec(sub)
            if key.endswith("/64"):
                self._q_dec(_q_net(key, 56))

    def _q_sweep(self, now_m: float) -> None:
        """Drops the quarantines that are over, so that the counts per /24, /56 and /48 hold live ones only. Called
        with the lock held, when a count stands at its limit, and at most once a second; the tables have at most
        4096 and 1024 entries."""
        if now_m - self._q_swept < 1.0:
            return
        self._q_swept = now_m
        for store in (self._local_quarantine, self._wide_quarantine):
            for k in [k for k, exp in store.items() if exp <= now_m]:
                self._q_delete(store, k)

    def _unquarantine(self, a, sa: str) -> None:
        """Lifts the quarantine an address is under (for an IPv6 address: the one of its /64, and the ones of its /56
        and its /48 if it has been quarantined as a whole network), scoped ones included."""
        key = _q_key(a, sa)
        with self._lock:
            self._q_delete(self._local_quarantine, key)
            for k in [x for x in self._scoped_quarantine if x.startswith(key + "|")]:
                self._scoped_quarantine.pop(k, None)
            if self._wide_quarantine:
                for name in _q_wide_names(a):
                    self._q_delete(self._wide_quarantine, name)

    def _q_evict(self, store: dict, cap: int) -> None:
        if len(store) <= cap:
            return
        now_m = time.monotonic()
        for k in [k for k, exp in store.items() if exp <= now_m]:
            self._q_delete(store, k)
        if len(store) > cap:
            # Still full: drop the oldest quarter (insertion order) instead of wiping every entry at once.
            for k in list(store)[:max(1, cap // 4)]:
                self._q_delete(store, k)

    def _quarantine_ip(self, ip: str | None, ttl: float | None = None, scope: str | None = None) -> bool:
        """`scope` narrows the quarantine to one forwarded client behind a shared address (CDN edge, corporate proxy)
        whenever the proxy topology was not declared, so one probe never locks out everyone behind that address.
        Returns True when the address (or address + scope) was not quarantined before."""
        a = _parse_ip(ip)
        if _is_protected_ip(a):
            return False
        sa = str(a)
        if len(self._allow_ips) and self._allow_ips.has(a, sa):
            return False
        if self._crw["on"] and self._crawler_of(a, sa, False):
            return False  # last line of defence: a known crawler is never quarantined
        ttl = max(1.0, min(86400.0, float(ttl or self.quarantine_ttl)))
        if scope and scope.startswith("ua~"):
            ssc = scope
        else:
            sc = _parse_ip(scope) if scope else None
            ssc = _q_key(sc, str(sc)) if sc is not None else ""
        # The tables name an IPv6 client by its /64 (see _q_key); reports keep naming the address itself.
        qa = _q_key(a, sa)
        narrowed = bool(ssc) and ssc != qa
        if not narrowed and self._tp_has_ranges and self._trusted_proxies.has(a, sa):
            # The address the client resolved to lies inside the ranges declared as proxies: the header that was to
            # name the client named only proxies, so the connecting proxy stands for the client. Quarantining it would
            # refuse everything that proxy forwards.
            self._log("warn", "proxy_not_quarantined", "The client of a request that was to be quarantined resolved to an address inside the ranges declared in trusted_proxies, so the proxy stood for the client. No quarantine was set, because it would refuse everything that proxy forwards. Check the header your proxy sets (client_ip_header, X-Forwarded-For).")
            return False
        step = ""
        with self._lock:
            if self._escalate:
                # Optional: first offence 2 minutes, second 10 minutes, then the full duration.
                n = self._strikes.get(qa, 0)
                if len(self._strikes) >= 4096 and not n:
                    self._strikes.pop(next(iter(self._strikes)), None)
                self._strikes[qa] = n + 1
                ttl = min(ttl, 120.0 if n == 0 else 600.0 if n == 1 else ttl)
            now_m = time.monotonic()
            if narrowed:
                key = f"{qa}|{ssc}"
                fresh = not (self._scoped_quarantine.get(key, 0.0) > now_m)
                self._q_evict(self._scoped_quarantine, 2048)
                self._scoped_quarantine[key] = now_m + ttl
                return fresh
            fresh, step = self._q_store(qa, a, now_m, ttl)
        if step == "56":
            self._log("warn", "quarantine_widened", f"A whole IPv6 /56 network is quarantined now: {_Q_WIDE_56_AFTER} of its /64 networks were already quarantined, so one client seems to hold the whole /56. Set quarantine_widen / REDME_SHIELD_QUARANTINE_WIDEN to \"off\" to keep quarantines to single /64 networks.", 60.0)
        elif step == "48":
            self._log("warn", "quarantine_widened", f"A whole IPv6 /48 network is quarantined now: {_Q_SUB_MAX} of its /64 networks were already quarantined, so one client seems to hold the whole /48. quarantine_widen / REDME_SHIELD_QUARANTINE_WIDEN is \"48\"; \"56\", the default, does not go this far.", 60.0)
        return fresh

    def _q_store(self, qa: str, a, now_m: float, ttl: float) -> tuple:
        """Records an unscoped quarantine, with the lock held. Returns (new, step): `new` is False when the client was
        quarantined already or cannot be; `step` is "56" or "48" when a whole network was quarantined in place of the
        /64 (see quarantine_widen).

        Per IPv4 /24 at most 64 addresses are quarantined (the 65th is not). An IPv6 client is named by its /64, and
        one that holds more than that is quarantined as a whole: when a /56 already holds 8 live /64 quarantines,
        the next fresh /64 of it quarantines the /56; when a /48 already holds 64, the next fresh /64 of it
        quarantines the /48. The /64 quarantines under a wider one run out by themselves."""
        v6 = qa.endswith("/64")
        wide = self._wide_quarantine
        names = _q_wide_names(a) if v6 and self._widen != "off" else ()
        if wide and names:
            for name in (names[1], names[0]):
                exp = wide.get(name)
                if exp is not None:
                    if exp > now_m:
                        wide[name] = now_m + ttl  # a client that is quarantined already keeps its quarantine running
                        return False, ""
                    self._q_delete(wide, name)
        if qa in self._local_quarantine:
            self._local_quarantine[qa] = now_m + ttl
            return False, ""
        sub = _q_net(qa)
        sub56 = ""
        if sub:
            # At most 64 quarantined addresses per IPv4 /24 and 64 quarantined /64s per IPv6 /48. The counts hold live
            # quarantines only: at a limit, those that are over are dropped before it decides.
            if names:
                sub56 = names[0]
                n56 = self._q_sub.get(sub56, 0)
                if n56 >= _Q_WIDE_56_AFTER:
                    self._q_sweep(now_m)
                    if self._q_sub.get(sub56, 0) >= _Q_WIDE_56_AFTER:
                        self._q_put_wide(sub56, now_m + ttl)
                        return True, "56"
            n = self._q_sub.get(sub, 0)
            if n >= _Q_SUB_MAX:
                self._q_sweep(now_m)
                n = self._q_sub.get(sub, 0)
                if n >= _Q_SUB_MAX:
                    if names and self._widen == "48":
                        self._q_put_wide(names[1], now_m + ttl)
                        return True, "48"
                    return False, ""
            self._q_sub[sub] = n + 1
            if sub56:
                self._q_sub[sub56] = self._q_sub.get(sub56, 0) + 1
        self._q_evict(self._local_quarantine, 4096)
        self._local_quarantine[qa] = now_m + ttl
        return True, ""

    def _q_put_wide(self, name: str, until: float) -> None:
        self._q_evict(self._wide_quarantine, _Q_WIDE_MAX)
        self._wide_quarantine[name] = until

    def _q_wide_hit(self, a) -> bool:
        """Whether the /56 or the /48 of this client is quarantined as a whole at this moment. Called only while a
        whole network is quarantined at all."""
        for name in _q_wide_names(a):
            if self._q_hit(self._wide_quarantine, name):
                return True
        return False

    def _q_live(self, a, sa: str) -> bool:
        """Whether this client is in the local quarantine at this moment: under its own name, or under the name of its
        /56 or its /48."""
        return bool((self._local_quarantine and self._q_hit(self._local_quarantine, _q_key(a, sa)))
                    or (self._wide_quarantine and self._q_wide_hit(a)))

    def _q_held(self, ip: str) -> bool:
        """Whether this address (text) is in the local quarantine at this moment."""
        a = _parse_ip(ip)
        return a is not None and self._q_live(a, str(a))

    def _q_hit(self, store: dict, key: str) -> bool:
        exp = store.get(key)
        if exp is None:
            return False
        if exp > time.monotonic():
            return True
        with self._lock:
            self._q_delete(store, key)
        return False

    def _ip_rule(self, a, sa: str, sc, ssc: str, fleet: bool = False) -> str:
        """Why (if at all) this address would be refused, regardless of mode: 'quarantine' | 'fleet' | 'blocklist' | ''.

        `fleet` is False where the shared quarantine must not apply: the address may be a shared intermediary (a
        forwarded client is known for it), or the request carries the QA token."""
        block = self._lists["block"]
        scope_ok = sc is not None and not _is_protected_ip(sc)
        if a is None or _is_protected_ip(a):
            return "blocklist" if scope_ok and block.has(sc, ssc) else ""
        if self._local_quarantine and self._q_hit(self._local_quarantine, _q_key(a, sa)):
            return "quarantine"
        if self._wide_quarantine and self._q_wide_hit(a):
            return "quarantine"
        if sc is not None and self._scoped_quarantine and self._q_hit(self._scoped_quarantine, f"{_q_key(a, sa)}|{_q_key(sc, ssc)}"):
            return "quarantine"
        if fleet and self._fleet and self._fleet_hit(sa):
            return "fleet"
        if block.has(a, sa):
            return "blocklist"
        if scope_ok and block.has(sc, ssc):
            return "blocklist"
        return ""

    def _fleet_hit(self, sa: str) -> bool:
        until = self._fleet.get(sa)
        if until is None:
            return False
        if until > time.monotonic():
            return True
        self._fleet.pop(sa, None)
        return False

    def _fleet_apply(self, rows: list) -> None:
        """Addresses quarantined by another server of the same workspace, in force until their own end time. They are
        treated exactly like a local quarantine: the allow-list, known crawlers and `is_protected` come first."""
        wall = time.time()
        mono = time.monotonic()
        nxt: dict[str, float] = {}
        al = self._allow_ips
        for ip, until in rows:
            if len(al) and al.has(ipaddress.ip_address(ip), ip):
                continue
            nxt[ip] = mono + (until - wall)
        self._fleet = nxt
        if "fleet" not in self._by_rule:
            self._by_rule["fleet"] = 0
            self._would_by_rule["fleet"] = 0

    def _fleet_clear(self) -> None:
        if self._fleet:
            self._fleet = {}

    def _local_hit(self, ip: str | None = None, email: str | None = None, scope: str | None = None) -> bool:
        hit = False
        a = _parse_ip(ip)
        if a is not None:
            sa = str(a)
            if not (len(self._allow_ips) and self._allow_ips.has(a, sa)):
                sc = _parse_ip(scope) if scope else None
                rule = self._ip_rule(a, sa, sc, str(sc) if sc is not None else "", not scope)
                if rule:
                    crawler = self._crawler_of(a, sa) if self._crw["on"] else ""
                    if crawler:
                        self._crawler_pass(crawler, rule, sa, "")
                    else:
                        hit = True
        if not hit and email and len(email) <= _MAX_EMAIL * 4:
            lists = self._lists
            if email_hash(email) in lists["email_hash"]:
                hit = True
            else:
                dom = canonical_email(email).rpartition("@")[2]
                parts = dom.split(".")[-8:]
                if any(".".join(parts[i:]) in lists["domain"] for i in range(len(parts) - 1)):
                    hit = True
        return hit

    def blocked(self, ip: str | None = None, email: str | None = None, scope: str | None = None) -> bool:
        if self.disabled or self.mode != "enforce":
            return False
        return self._local_hit(ip, email, scope)

    def _failed(self, area: str, exc: Exception) -> None:
        self.last_error = area + ": " + str(exc)

    def is_disposable(self, address: str) -> bool:
        dom = canonical_email(address).rpartition("@")[2]
        if not dom:
            return False
        parts = dom.split(".")[-8:]
        return any(".".join(parts[i:]) in self._disposable for i in range(len(parts) - 1))

    def _decoy_world(self) -> dict:
        """The made-up facts every decoy of this installation agrees on: the name of the database host, its user and
        database, where the repository lives, who deploys, the branch, and the moment the repository was cloned. They
        are derived from the seed, so a client that reads several decoys finds the same server behind all of them,
        on every worker and after a restart."""
        w = self._world
        if w is None:
            w = {
                "words": [lst[int(self._h(f"w|{i}")[:2], 16) % len(lst)] for i, lst in enumerate(_DECOY_WORLD)],
                "t0": 1_700_000_000 + int(self._h("w|t")[:6], 16) % 34_560_000,
                "commit": self._h("h|#git")[:40],
            }
            self._world = w
        return w

    def _render_decoy(self, kind: str, ip: str, path: str, link: bool = False):
        k = kind if kind in _DECOY_KINDS else _LEGACY_KINDS.get(kind, "env")
        content_type, variants = _DECOY_KINDS[k]
        w = self._decoy_world()
        # One form per kind, and one secret per kind and requester: a copy of a file (`/.env.bak` beside `/.env`)
        # reads like the file, and the password of the database is the same wherever a decoy names it.
        body = variants[int(self._h(f"tpl|{k}")[:2], 16) % len(variants)]
        # The files of a clone carry its date; any other file was changed later, at a time that is its own.
        at = w["t0"] if k.startswith("git_") else w["t0"] + 3600 + int(self._h(f"lm|{path}")[:6], 16) % 7_772_400
        if "{T2}" in body:
            body = body.replace("{T2}", self._token(ip, f"#{k}2"))
        if "{T}" in body:
            body = body.replace("{T}", self._token(ip, f"#{k}"))
        if "{P}" in body:
            body = body.replace("{P}", self._token(ip, "#db"))
        if "{G}" in body:
            body = body.replace("{G}", self._token(ip, "#git"))
        if "{" in body:
            if "{B}" in body:
                body = body.replace("{B}", base64.b64encode(f"{w['words'][5]}:{self._token(ip, f'#{k}')}".encode()).decode())
            if "{H}" in body:
                body = body.replace("{H}", w["commit"])
            for i, word in enumerate(w["words"]):
                mark = "{W%d}" % i
                if mark in body:
                    body = body.replace(mark, word)
            if "{TS}" in body:
                body = body.replace("{TS}", str(w["t0"]))
            if "{DT}" in body:
                body = body.replace("{DT}", time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(at)))
            # Last, so that nothing in the operator's notice is taken for a placeholder.
            if "{N}" in body:
                body = body.replace("{N}", f"{_NOTICE_PREFIX[k]}{self._decoy_notice}\n" if self._decoy_notice and k in _NOTICE_PREFIX else "")
        # The link goes only to an address that is in the quarantine at this moment.
        mz = self._maze
        if link and mz is not None and k in _MAZE_DECOY_LINK and self._q_held(ip):
            body += self._maze_link(mz, k, ip, path)
        raw_body = body.encode("utf-8")
        # Served the way a static file is: a validator made from the body and a modification date (the same on every
        # request and on every instance that shares the seed). `private` keeps shared caches and CDNs from storing it.
        etag = f'"{len(raw_body):x}-{self._h("e|" + body)[:16]}"'
        return _decision(200, content_type, raw_body, [("ETag", etag), ("Last-Modified", formatdate(at, usegmt=True)), ("Cache-Control", "private, no-cache"), ("X-Robots-Tag", "noindex, nofollow")])

    # ---- what happened, for the operator -------------------------------------------------------------------------

    def _seen(self, typ: str, ip: str, path: str, rule: str, crawler: str = "") -> None:
        """Bounded callbacks, a ring of recent detections and one summary line a minute."""
        v = self._vis
        shown = ip
        if self._mask_ips and ip:
            shown = re.sub(r"\.\d+$", ".x", ip) if ":" not in ip else ":".join(ip.split(":")[:3]) + "::x"
        shown_path = _event_path(path)
        if crawler:
            # Crawler reports have a budget of their own (10, one more every 6 s), so they cannot use up the budget
            # of other detections or fill the ring of recent ones.
            b = v["b_crawler"]
            now = time.monotonic()
            b["tokens"] = min(10.0, b["tokens"] + (now - b["refill"]) / 6.0)
            b["refill"] = now
            if b["tokens"] < 1.0:
                v["suppressed"] += 1
                return
            b["tokens"] -= 1.0
            if len(self._recent) >= 20:
                self._recent.pop(0)
            self._recent.append({"at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "type": typ, "ip": shown, "path": shown_path, "rule": rule, "crawler": crawler})
            self._notify({"type": typ, "ip": shown, "path": shown_path, "rule": rule, "crawler": crawler})
            return
        if typ != "refused":
            if len(self._recent) >= 20:
                self._recent.pop(0)
            self._recent.append({"at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "type": typ, "ip": shown, "path": shown_path, "rule": rule})
            now = time.monotonic()
            # `canary_trip` and `quarantine` each have a small budget of their own (10, one more every 6 s), so a
            # flood of cheaper events cannot keep them from the operator.
            b = v["b_canary"] if typ == "canary_trip" else v["b_quarantine"] if typ == "quarantine" else v
            own = b is not v
            b["tokens"] = min(10.0 if own else 30.0, b["tokens"] + (now - b["refill"]) / (6.0 if own else 2.0))
            b["refill"] = now
            if b["tokens"] >= 1.0:
                b["tokens"] -= 1.0
                self._notify({"type": typ, "ip": shown, "path": shown_path, "rule": rule})
            else:
                v["suppressed"] += 1
        if typ == "quarantine":
            if len(v["quarantined"]) < 5:
                v["quarantined"].append(shown)
            v["qn"] += 1
        elif typ == "decoy_hit":
            v["decoy"] += 1
        elif typ == "canary_trip":
            v["canary"] += 1
        elif typ == "canary_seen":
            v["seen"] += 1
        elif typ == "scanner_ua":
            v["scanner"] += 1
        elif typ == "burst":
            v["burst"] += 1
        else:
            v["refused"] += 1
        self._arm_summary()

    def _arm_summary(self) -> None:
        v = self._vis
        if v["timer"] is None and not self._quiet:
            t = threading.Timer(60.0, self._flush_summary)
            t.daemon = True
            v["timer"] = t
            t.start()

    def _flush_summary(self) -> None:
        v = self._vis
        v["timer"] = None
        if not (v["qn"] or v["decoy"] or v["canary"] or v["seen"] or v["scanner"] or v["scanner_req"] or v["burst"] or v["refused"] or v["crawler"]):
            return
        parts = []
        if v["qn"]:
            parts.append(f"{v['qn']} address(es) {'would have been quarantined' if self.mode == 'observe' else 'quarantined'} ({', '.join(v['quarantined'])}{', …' if v['qn'] > len(v['quarantined']) else ''})")
        if v["decoy"]:
            parts.append(f"{v['decoy']} decoy hit(s)")
        if v["canary"]:
            parts.append(f"{v['canary']} canary replay(s)")
        if v["seen"]:
            parts.append(f"{v['seen']} request(s) carrying a canary in a URL, cookie or other non-credential place (refused, not quarantined)")
        if v["scanner_req"]:
            parts.append(f"{v['scanner_req']} request(s) with a scanner User-Agent ({v['scanner']} address(es) first seen this minute)")
        if v["burst"]:
            parts.append(f"{v['burst']} address(es) with a 404/401 burst")
        if v["refused"]:
            parts.append(f"{v['refused']} request(s) refused")
        if v["crawler"]:
            parts.append(f"{v['crawler']} request(s) from known crawler addresses matched a rule and were let through")
        line = f"[redme-shield] last minute: {', '.join(parts)}{' (observe mode: nothing was refused)' if self.mode == 'observe' else ''}."
        v.update(qn=0, quarantined=[], decoy=0, canary=0, seen=0, scanner=0, scanner_req=0, burst=0, refused=0, crawler=0)
        try:
            if self._logger:
                self._logger("info", line, {"code": "summary"})
            else:
                sys.stderr.write(line + "\n")
        except Exception:
            pass

    def _note_status(self, status: int, a, scope, path: str, browser: bool = False) -> None:
        """404 / 401 answers per address. Default: observe and report. Quarantine is opt-in (burst="quarantine"),
        because a shared address or a page with broken asset links can produce the same pattern. `browser` says that
        a browser assembled the request (see _sent_by_browser): it is counted and reported like any other, and it
        never moves an address towards a quarantine, because a page on another site can make a visitor's browser
        send any number of such requests."""
        if (status != 404 and status != 401) or a is None or self._burst == "off" or _is_protected_ip(a):
            return
        sa = str(a)
        qa = _q_key(a, sa)
        now = time.monotonic()
        # [start of the minute, requests, reported, requests no browser assembled, quarantine decided]
        b = self._bursts.get(qa)
        if b is None or now - b[0] > 60.0:
            if b is None and len(self._bursts) >= 4096:
                self._bursts.pop(next(iter(self._bursts)), None)
            b = self._bursts[qa] = [now, 0, False, 0, False]
        b[1] += 1
        if not browser:
            b[3] += 1
        report = b[1] >= self._burst_threshold and not b[2]
        act = self._burst == "quarantine" and b[3] >= self._burst_threshold and not b[4]
        if not report and not act:
            return
        crawler = self._crawler_of(a, sa) if self._crw["on"] else ""
        if report:
            b[2] = True
            if crawler:
                self._crawler_pass(crawler, "burst", sa, path)
            else:
                self._cv["bursts"] += 1
                self._seen("burst", sa, path, "burst")
        if act:
            b[4] = True
            if not crawler and self.mode == "enforce" and not (len(self._allow_ips) and self._allow_ips.has(a, sa)):
                if self._quarantine_ip(sa, self.quarantine_ttl, str(scope) if scope is not None else ""):
                    self._seen("quarantine", sa, path, "burst")

    # ---- client address trust boundary ---------------------------------------------------------------------------

    def resolve_client(self, peer_raw: str | None, headers: dict | None = None, framework_ip: str | None = None) -> tuple[str, str]:
        """Returns (ip, scope). `ip` is the address rules apply to. `scope` is set when `ip` may be a shared
        intermediary (undeclared proxy/CDN): quarantine then covers only that forwarded client."""
        a, sc = self._resolve(peer_raw, headers or {}, framework_ip)
        return (str(a) if a is not None else ""), (str(sc) if sc is not None else "")

    def _resolve(self, peer_raw, headers: dict, framework_ip=None):
        pa = _parse_ip(peer_raw)
        if not self.trust_proxy:
            return pa, None
        tp = self._trusted_proxies
        peer_trusted = (tp is not None and pa is not None and tp.has(pa, str(pa))) or (self._trust_private_peers and _is_protected_ip(pa))
        xff_raw = headers.get("x-forwarded-for") or ""
        if len(xff_raw) > _MAX_XFF:
            xff_raw = xff_raw[-_MAX_XFF:]
        # When the header holds several values (a second header line, or a proxy that appends), the last one is the
        # one the nearest proxy wrote; anything before it came with the request.
        hdr_raw = (headers.get(self.client_ip_header) or "") if self.client_ip_header else ""
        hdr_cut = len(hdr_raw) > _MAX_XFF
        if hdr_cut:
            hdr_raw = hdr_raw[-_MAX_XFF:]
        hdr_a = _parse_ip(hdr_raw[hdr_raw.rfind(",") + 1:]) if hdr_raw else None
        if hdr_a is not None and self._tp_has_ranges and tp.has(hdr_a, str(hdr_a)):
            # The last value is one of the declared proxies (the header is one that proxies append to, such as
            # X-Forwarded-For): a proxy is never the client. The client is the right-most value outside the declared
            # ranges; when there is none, the header counts as absent.
            self._log("warn", "header_proxy_value", f"{self.client_ip_header} ended with an address inside trusted_proxies, so the nearest value outside those ranges was used as the client. client_ip_header is meant for a header that holds the client address alone (CF-Connecting-IP, True-Client-IP); with trusted_proxies declared, X-Forwarded-For is read without naming it there.")
            hdr_a = None
            for piece in hdr_raw.split(",")[(1 if hdr_cut else 0):-1][:-17:-1]:
                cand = _parse_ip(piece)
                if cand is None:
                    break  # a value that is no address: what is left of it says nothing
                if not tp.has(cand, str(cand)):
                    hdr_a = cand
                    break

        if not peer_trusted:
            # Direct client, or a proxy we were not told about. Forwarded values are claims, never identities.
            claimed = hdr_a
            if claimed is None and xff_raw:
                claimed = _parse_ip(xff_raw.rsplit(",", 1)[-1])
            if claimed is None and framework_ip:
                claimed = _parse_ip(framework_ip)
            if claimed is not None and claimed != pa:
                self._note_proxy(str(pa) if pa is not None else "", str(claimed))
                # Declared topology: this peer is not one of the operator's proxies, so its headers are ignored outright.
                if not self._explicit_proxy:
                    return pa, claimed
            return pa, None
        if hdr_a is not None:
            # With proxy ranges declared, the client header counts only when the hop that handed it to our own
            # (private) infrastructure is inside those ranges. Otherwise anyone who can reach the load balancer
            # directly could name an arbitrary victim in the header. Without ranges, the header is taken from any
            # trusted peer: only safe when the proxy overwrites it and the app is reachable through it alone.
            if not self._tp_has_ranges:
                return hdr_a, None
            edge = pa if (pa is not None and not _is_protected_ip(pa)) else None
            if edge is None and xff_raw:
                for piece in xff_raw.split(",")[:-17:-1]:
                    cand = _parse_ip(piece)
                    if cand is not None and not _is_protected_ip(cand):
                        edge = cand
                        break
            if edge is not None and tp.has(edge, str(edge)):
                return hdr_a, None
            self._log("warn", "header_untrusted_hop", f"A request carried {self.client_ip_header} but did not arrive through a declared proxy range; the header was ignored for it. If this is your CDN, its ranges are missing from trusted_proxies; if not, someone is reaching the origin directly — restrict the origin to the CDN ranges.")
        if not xff_raw:
            fa = _parse_ip(framework_ip) if framework_ip else None
            return (fa if fa is not None else pa), None
        if not self._explicit_proxy:
            # Undeclared topology. Only the right-most entry was certainly appended by the proxy that connected to us;
            # it is the address rules apply to, even when it is private (behind SNAT a proxy appends a private
            # address, and skipping it would promote the client-written entry to its left to an attested one). If
            # another entry precedes it, the right-most address may itself be a CDN edge, so the preceding entry
            # narrows the scope.
            last = prev = None
            for piece in xff_raw.split(",")[:-33:-1]:
                cand = _parse_ip(piece)
                if cand is None:
                    continue
                if last is None:
                    last = cand
                else:
                    prev = cand
                    break
            if last is None:
                return pa, None
            if prev is not None and prev != last:
                self._obs["chain"] += 1
                self._log("info", "xff_chain", "X-Forwarded-For shows more than one hop. Until trusted_proxies / trust_proxy_hops is set, IP quarantine is scoped to each forwarded client so users behind a shared proxy or CDN edge are never locked out together. If the extra hops are your own private-address proxies that each append the address they saw, declare trusted_proxies=['private']. Run `npx redme-shield doctor` for the exact setting.")
                return last, prev
            if not self._obs["done"]:
                self._observe_single_hop(last, headers)
            return last, None
        parts = [x for x in (_parse_ip(p) for p in xff_raw.split(",")) if x is not None]
        if not parts:
            return pa, None
        if tp is not None:
            i = len(parts) - 1
            hops = 1
            while i > 0 and hops < 16 and (tp.has(parts[i], str(parts[i])) or (self._trust_private_peers and _is_protected_ip(parts[i]))):
                i -= 1
                hops += 1
            return self._check_resolved(parts[i]), None
        idx = len(parts) - self.trust_proxy_hops
        if idx < 0:
            self._log("warn", "xff_short", f"X-Forwarded-For carries fewer entries than trust_proxy_hops={self.trust_proxy_hops}; a request reached the app without passing every declared proxy. Falling back to the socket address for such requests.")
            return pa, None
        return self._check_resolved(parts[idx]), None

    def _observe_single_hop(self, a, headers: dict) -> None:
        """Advice only, never applied automatically. It is given only when nothing suggests a CDN or a second proxy:
        no multi-hop request ever, no CDN marker header ever, at least 20 different client addresses, over 10 minutes.
        (Someone sending requests straight to the origin of a CDN-fronted site must not be able to talk the operator
        into trust_proxy_hops=1, which would quarantine whole CDN edges.)"""
        o = self._obs
        if not o["first"]:
            o["first"] = time.monotonic()
        if len(o["distinct"]) < 20 and not _is_protected_ip(a):
            o["distinct"].add(int(a))
        if not o["cdn"]:
            for name in _CDN_MARKER_HEADERS:
                if name in headers:
                    o["cdn"] = True
                    break
        o["single"] += 1
        if o["single"] & 255 or o["single"] < 512:
            return
        if o["cdn"]:
            o["done"] = True
            self._log("info", "cdn_hint", "Requests carry CDN headers, so the app appears to sit behind a CDN. Do NOT set trust_proxy_hops=1 here. For strict per-address quarantine declare the CDN ranges in trusted_proxies (plus 'private' if a load balancer sits in between) together with client_ip_header, and let only the CDN reach the origin.")
        elif o["chain"] > 0:
            o["done"] = True
        elif len(o["distinct"]) >= 20 and time.monotonic() - o["first"] >= 600.0:
            o["done"] = True
            self._log("info", "proxy_hint", "Traffic so far looks like exactly one proxy in front of the app (private peer, one X-Forwarded-For entry, many different clients). ONLY IF no CDN or other proxy sits in front of that proxy, set REDME_SHIELD_TRUST_PROXY_HOPS=1 (or trust_proxy_hops=1) for strict per-address quarantine; without it a prober can escape the local quarantine by adding a forged X-Forwarded-For entry. If a CDN is in front, do not set it — declare trusted_proxies + client_ip_header instead.")

    def _check_resolved(self, a):
        if _is_protected_ip(a):
            self._log("warn", "client_private", "The declared proxy settings resolve client addresses to private/loopback ranges, so IP rules cannot apply. trust_proxy_hops is probably too high, or trusted_proxies lists an address that is not a proxy.")
        return a

    def _note_proxy(self, peer: str, claimed: str) -> None:
        if "untrusted_proxy" in self._warned:
            return
        seen = self._proxy_seen.get(peer)
        if seen is None:
            if len(self._proxy_seen) >= 64:
                self._proxy_seen.clear()
            seen = self._proxy_seen[peer] = set()
        seen.add(claimed)
        if len(seen) >= 3:
            self._proxy_seen.clear()
            self._log("warn", "untrusted_proxy", f"Requests from {peer} carry forwarding headers for several different clients, so it looks like a reverse proxy or CDN that is not declared. Client addresses are not trusted from it (quarantine stays scoped per forwarded client). Declare it with trusted_proxies / REDME_SHIELD_TRUSTED_PROXIES, plus client_ip_header if your CDN sets one.")

    # ---- decisions -----------------------------------------------------------------------------------------------

    # ---- known crawlers ------------------------------------------------------------------------------------------

    def _crawler_of(self, a, sa: str, start: bool = True) -> str:
        """Which known crawler (if any) an address belongs to: "" or an operator id. Never waits. Published ranges
        and allow_crawler_cidrs are a table lookup. With DNS verification on, an address outside every range is known
        only once its lookup has finished: the lookup is started here, in the background, and until it answers the
        address is not a crawler. This runs only when a rule is about to act on a request, never for one that passes."""
        k = self._crw
        if not k["on"] or a is None:
            return ""
        if k["custom"] is not None and k["custom"].has(a, sa):
            return "custom"
        table = k["table"]
        if table is None:
            global _builtin_crawler_table
            if k["lists"] is not None or k["skip"]:
                table = _build_crawler_table(k["lists"] or _crawler_lists(), k["skip"])
            else:
                if _builtin_crawler_table is None:
                    _builtin_crawler_table = _build_crawler_table(_crawler_lists())
                table = _builtin_crawler_table
            k["table"] = table
        op = _crawler_find(table, a)
        d = k["dns"]
        if op or d is None or _is_protected_ip(a):
            return op
        known = d["cache"].get(sa)
        if known is not None and known[1] > time.monotonic():
            return known[0]
        if start:
            self._crawler_dns_start(sa)
        return ""

    def crawler_of(self, ip: str | None) -> str:
        """"" or the id of the known crawler this address belongs to, from what is known right now (no waiting)."""
        a = _parse_ip(ip)
        return self._crawler_of(a, str(a)) if a is not None else ""

    def verify_crawler(self, ip: str | None) -> str:
        """Like crawler_of(), but waits for a DNS verification that is in progress (at most crawler_dns_timeout)."""
        a = _parse_ip(ip)
        if a is None:
            return ""
        sa = str(a)
        op = self._crawler_of(a, sa)
        d = self._crw["dns"]
        if op or d is None:
            return op
        job = d["flying"].get(sa)
        if job is not None:
            job["done"].wait(d["timeout"] + 0.05)
        known = d["cache"].get(sa)
        return known[0] if known is not None and known[1] > time.monotonic() else ""

    def _crawler_pass(self, op: str, rule: str, sa: str, pl: str) -> None:
        k = self._crw
        k["passed"] += 1
        k["by_rule"][rule] = k["by_rule"].get(rule, 0) + 1
        k["by_crawler"][op] = k["by_crawler"].get(op, 0) + 1
        self._vis["crawler"] += 1
        self._arm_summary()
        # Every request is counted; it is reported once per address and rule per 10 minutes. A replayed canary is
        # reported each time (within the event budget): a crawler has no reason to send one.
        if rule != "canary":
            key = f"{sa}|{rule}"
            now = time.monotonic()
            last = k["seen"].get(key)
            if last is not None and now - last <= 600.0:
                return
            if len(k["seen"]) >= 1024:
                k["seen"].clear()
            k["seen"][key] = now
        self._seen("crawler_pass", sa, pl, rule, op)

    def _crawler_dns_suffix(self, host: str) -> str:
        """host name -> operator id when the name lies under an accepted suffix and, where the rule names a form, has it
        ("" otherwise). A form is: exactly one label under the suffix, starting with the rule's prefix and followed by
        digits, a-f and "-" only (the address written into the name)."""
        if len(host) > 253 or not _DNS_HOST_RX.match(host):
            return ""
        sfx = self._crw["dns"]["suffixes"]
        first = host.find(".")
        at = first
        while at > 0:
            for op, pre in sfx.get(host[at + 1:], ()):
                if not pre or (at == first and _crawler_label_fits(host, at, pre)):
                    return op
            at = host.find(".", at + 1)
        return ""

    def _crawler_dns_start(self, sa: str):
        """Bounded: at most _CRAWLER_DNS_FLYING lookups at once (plus at most _CRAWLER_DNS_STUCK that ran past the time
        allowed and are still held by the resolver) and about ten new ones a second. Beyond that the address is
        simply not verified now (the ordinary rules apply to it, exactly as without this feature)."""
        d = self._crw["dns"]
        with self._crw_lock:
            job = d["flying"].get(sa)
            if job is not None:
                return job
            now = time.monotonic()
            d["tokens"] = min(20.0, d["tokens"] + (now - d["refill"]) * 10.0)
            d["refill"] = now
            block = _crawler_block(sa)
            stuck = 0
            if len(d["flying"]) >= _CRAWLER_DNS_FLYING:
                slow = d["slow"]
                for other in d["flying"].values():
                    if now - other["t0"] > d["timeout"]:
                        stuck += 1
                        if other["block"] not in slow and len(slow) >= _CRAWLER_DNS_SLOW_BLOCKS:
                            slow.pop(next(iter(slow)), None)
                        slow[other["block"]] = now + _CRAWLER_DNS_SLOW_S
            if (len(d["flying"]) - stuck >= _CRAWLER_DNS_FLYING or stuck > _CRAWLER_DNS_STUCK or d["tokens"] < 1.0
                    or d["blocks"].get(block, 0) >= _CRAWLER_DNS_PER_BLOCK or d["slow"].get(block, 0.0) > now):
                d["n"]["skipped"] += 1
                return None
            d["slow"].pop(block, None)
            d["tokens"] -= 1.0
            d["n"]["lookups"] += 1
            d["blocks"][block] = d["blocks"].get(block, 0) + 1
            job = {"done": threading.Event(), "block": block, "t0": now}
            d["flying"][sa] = job
        try:
            threading.Thread(target=self._crawler_dns_job, args=(sa, job), daemon=True, name="redme-shield-dns").start()
        except Exception:  # noqa: BLE001 - no thread available: not verified now
            with self._crw_lock:
                d["flying"].pop(sa, None)
                self._crawler_dns_block_done(d, block)
            job["done"].set()
            return None
        return job

    @staticmethod
    def _crawler_dns_block_done(d: dict, block: str) -> None:
        left = d["blocks"].get(block, 1) - 1
        if left > 0:
            d["blocks"][block] = left
        else:
            d["blocks"].pop(block, None)

    def _crawler_dns_job(self, sa: str, job: dict) -> None:
        d = self._crw["dns"]
        t0 = time.monotonic()
        op, sure, host = "", False, ""
        try:
            op, sure, host = self._crawler_dns_verify(sa)
        except LookupError:
            sure = True
        except Exception:  # noqa: BLE001 - a resolver error is "not verified now"
            sure = False
        # The system resolver cannot be interrupted, so the deadline is applied to the answer: one that took longer
        # than the time allowed counts as a failed lookup, whatever it says.
        if time.monotonic() - t0 > d["timeout"]:
            op, sure = "", False
        with self._crw_lock:
            d["flying"].pop(sa, None)
            self._crawler_dns_block_done(d, job["block"])
            d["cache"].pop(sa, None)
            if len(d["cache"]) >= _CRAWLER_DNS_CACHE:
                d["cache"].pop(next(iter(d["cache"])), None)
            d["cache"][sa] = (op, time.monotonic() + (_CRAWLER_DNS_OK_S if op else _CRAWLER_DNS_NO_S if sure else _CRAWLER_DNS_ERR_S))
            d["n"]["verified" if op else "unverified" if sure else "failed"] += 1
        if op:
            # Whatever the ordinary rules did to this address while the lookup ran is undone.
            qa = _parse_ip(sa)
            if qa is not None:
                self._unquarantine(qa, sa)
            self._seen("crawler_verified", sa, "", host[:120], op)
        job["done"].set()

    def _crawler_dns_verify(self, sa: str):
        """Forward-confirmed reverse DNS: the address must have a PTR name under an accepted suffix, and that name
        must resolve back to the same address. A PTR record alone proves nothing (whoever holds an address writes
        its PTR). Returns (operator id, definite answer, host name)."""
        res = self._crw["dns"]["resolver"]
        six = ":" in sa
        names = res.reverse(sa)
        tried = 0
        for raw in list(names)[:8] if isinstance(names, (list, tuple)) else []:
            host = str(raw or "").lower()
            if host.endswith("."):
                host = host[:-1]
            op = self._crawler_dns_suffix(host)
            if not op:
                continue
            tried += 1
            if tried > 2:
                break
            back = res.resolve(host, 6 if six else 4)
            for item in list(back)[:64] if isinstance(back, (list, tuple)) else []:
                b = _parse_ip(str(item))
                if b is not None and str(b) == sa:
                    return op, True, host
        return "", True, ""

    def load_crawler_ranges(self, doc, source: str = "loaded") -> dict:
        """Replaces the ranges of the operators named in `doc` ({"ops": {id: [cidr, …]}}, as fetch_crawler_ranges()
        and `redme-shield crawlers update` produce). An operator's list is taken only if every entry validates and
        it is not less than half as long as the list in use; otherwise the list in use is kept and the reason
        reported. Returns {"updated": [ids], "kept": {id: reason}}."""
        k = self._crw
        rep: dict = {"updated": [], "kept": {}}
        given = doc.get("ops") if isinstance(doc, dict) else None
        if not isinstance(given, dict):
            rep["kept"]["*"] = "not a crawler ranges document"
            return rep
        cur = k["lists"] or _crawler_lists()
        nxt = dict(cur)
        grew = []
        for op in _CRAWLER_IDS:
            if op not in given:
                continue
            items = given[op]
            try:
                if not isinstance(items, list) or any(not isinstance(c, str) for c in items):
                    raise ValueError("not a list of prefixes")
                _check_crawler_list(items)
                had = len(cur[op]) if k["lists"] is not None else _CRAWLER_PUBLISHED[op]
                if len(items) * 2 < had:
                    raise ValueError(f"shrank from {had} to {len(items)} entries")
                if len(items) > max(had * _CRAWLER_GROW, _CRAWLER_GROW_ENTRIES):
                    raise ValueError(f"grew from {had} to {len(items)} entries")
                was4, was6 = _crawler_space(cur[op])
                now4, now6 = _crawler_space(items)
                if now4 > _CRAWLER_MAX_V4:
                    raise ValueError(f"covers {now4} IPv4 addresses, more than the {_CRAWLER_MAX_V4} allowed for one operator")
                if now6 > _CRAWLER_MAX_V6:
                    raise ValueError(f"covers {int(now6)} IPv6 /64s, more than the {_CRAWLER_MAX_V6} allowed for one operator")
                if now4 > max(was4 * _CRAWLER_GROW, _CRAWLER_GROW_V4):
                    raise ValueError(f"covers {now4} IPv4 addresses, more than {_CRAWLER_GROW} times the {was4} in use")
                if now6 > max(was6 * _CRAWLER_GROW, _CRAWLER_GROW_V6):
                    raise ValueError(f"covers {int(now6)} IPv6 /64s, more than {_CRAWLER_GROW} times the {int(was6)} in use")
                if now4 > was4 * 1.5 and now4 > _CRAWLER_GROW_V4:
                    grew.append(f"{op} {was4} to {now4} IPv4 addresses")
                nxt[op] = [c.strip() for c in items]
                rep["updated"].append(op)
            except ValueError as e:
                rep["kept"][op] = str(e)[:120]
        if rep["updated"]:
            t4 = 0
            t6 = 0.0
            for op in nxt:
                sp4, sp6 = _crawler_space(nxt[op])
                t4 += sp4
                t6 += sp6
            if t4 > _CRAWLER_TOTAL_V4 or t6 > _CRAWLER_TOTAL_V6:
                for op in rep["updated"]:
                    rep["kept"][op] = f"the combined ranges would cover {t4} IPv4 addresses and {int(t6)} IPv6 /64s, more than the {_CRAWLER_TOTAL_V4} and {_CRAWLER_TOTAL_V6} allowed"
                rep["updated"] = []
                return rep
            when = doc.get("updated")
            k["lists"] = nxt
            k["table"] = None
            k["source"] = str(source)[:16]
            k["updated"] = when if isinstance(when, str) and _ISO_RX.match(when) else time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            if grew:
                self._log("warn", "crawlers_list_grew", f"Crawler ranges: a list grew by more than half ({'; '.join(grew[:4])}). Check that the source is the operator's own.")
        return rep

    def refresh_crawler_ranges(self, timeout: float = 5.0) -> dict:
        """Opt-in: downloads the published lists now and applies them to this instance. Nothing calls this for you.
        Blocking (call it from a start-up hook or a scheduled job, not from a request). Returns
        {"updated": [ids], "kept": {id: reason}}; a list that failed, did not validate or shrank by more than half
        leaves the ranges in use untouched."""
        if not self._crw["on"]:
            return {"updated": [], "kept": {"*": "known crawlers are switched off"}}
        doc = fetch_crawler_ranges(timeout)
        rep = self.load_crawler_ranges(doc, "refreshed")
        rep["kept"].update(doc["failed"])
        refused = [op for op in rep["kept"] if op not in doc["failed"]]
        if refused:
            self._log("warn", "crawlers_update_kept", f"Crawler range update: the ranges in use were kept for {', '.join(refused[:8])} ({str(rep['kept'][refused[0]])[:100]}).")
        return rep

    def _crawler_stats(self) -> dict:
        k = self._crw
        d = k["dns"]
        dns = {"enabled": False}
        if d is not None:
            dns = {"enabled": True, "suffixes": [f"{pre}*.{sfx}" if pre else sfx for sfx, rules in d["suffixes"].items() for _op, pre in rules], "refused": list(d["refused"]), "timeout_s": d["timeout"], "cached": len(d["cache"]), "in_progress": len(d["flying"]), **d["n"]}
        return {
            "enabled": k["on"],
            "snapshot": _CRAWLER_SPEC["date"],
            "source": k["source"],
            "updated": k["updated"],
            "operators": [op for op in _CRAWLER_IDS if op not in k["skip"]],
            "custom_ranges": len(k["custom"]) if k["custom"] is not None else 0,
            "passed": k["passed"],
            "by_rule": dict(k["by_rule"]),
            "by_crawler": dict(k["by_crawler"]),
            "dns": dns,
        }

    def _may_act(self, rule: str, a, sa: str, sc, ssc: str, pl: str, req, test: bool) -> bool:
        """Protected or allow-listed callers are never blocked or deceived: the hit is counted and reported instead."""
        if test:
            return True
        al = self._allow_ips
        # Only the address established by the trust boundary (socket, or attested by a trusted proxy) can be
        # allow-listed. A forwarded *claim* (`sc`) never is: anyone can write an allow-listed address into a header.
        if len(al) and a is not None and al.has(a, sa):
            self._c["allowlisted"] += 1
            return False
        # A known crawler (by address — a forwarded claim or a User-Agent never counts) is let through and reported.
        if self._crw["on"] and a is not None:
            crawler = self._crawler_of(a, sa)
            if crawler:
                self._crawler_pass(crawler, rule, sa, pl)
                return False
        if self._is_protected is not None and req is not None:
            try:
                prot = self._is_protected(req) is True
            except Exception:
                # A failing hook protects the caller (never block on our own doubt) — and says so, because a hook
                # that always raises would silently switch enforcement off.
                prot = True
                self._log("warn", "hook_error", "is_protected raised an exception; the caller was treated as protected (not blocked). Fix the hook: while it raises, matched rules do not act.")
            if prot:
                self._c["protected_hits"] += 1
                self._notify({"type": "protected_hit", "rule": rule, "ip": sa, "path": _event_path(pl)})
                # A protected caller is a real user: only the shape of the path leaves the process.
                self._auto_event("protected_hit", sa, {"rule": rule, "path": shape_path(pl, False)})
                return False
        return True

    def _count(self, rule: str, pl: str, hdr: dict, test: bool, enforced: bool) -> None:
        if test:
            return
        if enforced:
            self._by_rule[rule] += 1
            return
        self._c["would_block"] += 1
        self._would_by_rule[rule] += 1
        # Heuristic only: a request that carries a session cookie or credentials is more likely a real user.
        if hdr.get("cookie") or hdr.get("authorization"):
            self._c["likely_legit"] += 1
        if rule == "quarantine":
            return  # follow-up requests of an already detected client would bury the paths that matter
        key = pl[:80]
        if key in self._top_paths:
            self._top_paths[key] += 1
        elif len(self._top_paths) < 64:
            self._top_paths[key] = 1

    def decide_request(
        self, method: str, path: str, query: str = "", host: str = "", client_ip: str | None = None,
        headers: dict | None = None, *, client_scope: str | None = None, req=None, _lower: bool = False, _pre=None, _stream: bool = False, _watch: list | None = None,
    ) -> tuple[int, str, bytes] | None:
        if self.disabled:
            return None
        c = self._c
        n = c["requests"]
        c["requests"] = n + 1
        if _pre is None:
            _pre = (_parse_ip(client_ip), _parse_ip(client_scope) if client_scope else None)
        # `_stream` is set by the ASGI middleware of this module only: it can write a response piece by piece.
        # `_watch`, from the middleware too: a list that is told when the path is one the rule server asked to look at.
        if n & 31:
            return self._decide(method, path, query, host, _pre[0], _pre[1], headers, req, _lower, _stream, _watch)
        t0 = time.perf_counter_ns()
        try:
            return self._decide(method, path, query, host, _pre[0], _pre[1], headers, req, _lower, _stream, _watch)
        finally:
            self._samples[c["sample_n"] & 511] = (time.perf_counter_ns() - t0) / 1000.0
            c["sample_n"] += 1

    def _decide(self, method, path, query, host, a, sc, headers, req, lower, stream=False, watch=None):
        c = self._c
        hdr = headers or {}
        if not lower and hdr:
            hdr = {str(k).lower(): str(v) for k, v in hdr.items()}
        pl = path or "/"
        long_path = len(pl) > _MAX_PATH
        if long_path:
            pl = pl[:_MAX_PATH]
        written = pl
        pl = pl.lower()
        # A path with a `..` or `.` segment, a doubled slash or a control character is never exempt, and neither is
        # one longer than the part that is looked at: what the application (or a server behind it) makes of such a
        # path need not lie under the exempt prefix.
        if self._allow_paths and not long_path and not _UNSETTLED_PATH_RX.search(pl):
            for ap in self._allow_paths:
                if pl.startswith(ap):
                    c["passed"] += 1
                    self._use["skipped"] += 1
                    return None
        ua = hdr.get("user-agent", "")
        if len(ua) > _MAX_UA:
            ua = ua[:_MAX_UA]
        sa = str(a) if a is not None else ""
        ssc = str(sc) if sc is not None else ""
        test = False
        if self._test_digest is not None:
            got = hdr.get("x-redme-shield-test")
            if got and len(got) <= 256 and hmac.compare_digest(hashlib.sha256(got.encode("utf-8", "replace")).digest(), self._test_digest):
                test = True
                c["tests"] += 1
        enforce = self.mode == "enforce"
        L = self._lists

        # 1. A replayed canary token: the caller is using credentials that only ever existed inside a decoy.
        q = query or ""
        q_scope = ssc or (f"ua~{self._h('ua|' + ua)[:10]}" if self._ua_scope and ua else "")
        # Reported with a hit: whether a quarantine for this request names the address alone, or the address together
        # with a forwarded client or a User-Agent. The rule server does not share a narrowed one with other servers.
        narrow = bool(q_scope) and q_scope != sa
        canary = self._find_canary(hdr, q, pl)
        if canary and self._canary_used(canary, a, sa, sc, ssc, q_scope, narrow, pl, q, ua, hdr, req, test):
            self._count("canary", pl, hdr, test, enforce)
            if enforce:
                if not test:
                    c["blocked"] += 1
                return self._forbidden

        # 1b. A follow-up page for a quarantined address that follows the link out of a decoy (see _maze_gate).
        mz = self._maze
        if mz is not None and len(pl) >= mz["plen"] + _MAZE_TOKEN_LEN and pl.startswith(mz["prefix"]):
            page = self._maze_gate(mz, method, pl, a, sa, sc, ssc, narrow, req, test, stream)
            if page is not None:
                return page

        # 2. Local quarantine and the paired blocklist.
        ip_rule = self._ip_rule(a, sa, sc, ssc, not ssc and not test)
        if not ip_rule and q_scope and not ssc and a is not None and self._scoped_quarantine and self._q_hit(self._scoped_quarantine, f"{_q_key(a, sa)}|{q_scope}"):
            ip_rule = "quarantine"
        if ip_rule and self._may_act(ip_rule, a, sa, sc, ssc, pl, req, test):
            if ip_rule == "fleet":
                self._fleet_n["window"] += 1
                if enforce:
                    self._fleet_n["refused"] += 1
            self._count(ip_rule, pl, hdr, test, enforce)
            if enforce:
                if not test:
                    c["blocked"] += 1
                    self._seen("refused", sa, pl, ip_rule)
                return self._forbidden

        # 3. Paired User-Agent signatures.
        uas = L["dynamic_uas"]
        if uas and ua:
            ua_l = ua.lower()
            for sig in uas:
                if sig in ua_l:
                    if self._may_act("ua", a, sa, sc, ssc, pl, req, test):
                        if not test:
                            self._record_probe("ua_block", method, host, pl, q, 403, sa, ua, _header_shape(hdr) if self.cloud_enabled else "")
                        self._count("ua", pl, hdr, test, enforce)
                        if enforce:
                            if not test:
                                c["blocked"] += 1
                            return self._forbidden
                    break

        # 3b. Default User-Agents of public scanning tools: observed and reported; refused only when asked to.
        if self._scanner_ua != "off" and ua:
            m = self._scanner_sig(ua)
            if m and not test and self._may_act("ua", a, sa, sc, ssc, pl, req, test):
                self._cv["scanner_ua"] += 1
                self._vis["scanner_req"] += 1
                self._arm_summary()
                # Reported once per address per 10 minutes (every request is counted): a scan must not use up the
                # event budget that decoy hits, quarantines and bursts need.
                now_s = time.monotonic()
                last_s = self._scanner_seen.get(sa)
                if last_s is None or now_s - last_s > 600.0:
                    if len(self._scanner_seen) >= 1024:
                        self._scanner_seen.clear()
                    self._scanner_seen[sa] = now_s
                    self._seen("scanner_ua", sa, pl, m)
                if self._scanner_ua == "block" and enforce:
                    c["blocked"] += 1
                    self._by_rule["ua"] += 1
                    return self._forbidden

        # 3c. Explicit headless browser / automation User-Agents: observed by default; refused when `headless_ua="block"`.
        if self._headless_ua != "off" and ua:
            hm = self._headless_sig(ua)
            if hm and not test:
                if self._bypass_digest is not None and self._is_bypass(hdr):
                    c["allowlisted"] += 1
                elif self._may_act("ua", a, sa, sc, ssc, pl, req, test):
                    self._cv["headless_ua"] += 1
                    now_h = time.monotonic()
                    last_h = self._headless_seen.get(sa)
                    if last_h is None or now_h - last_h > 600.0:
                        if len(self._headless_seen) >= 1024:
                            self._headless_seen.clear()
                        self._headless_seen[sa] = now_h
                        self._seen("headless_ua", sa, pl, hm)
                    if self._headless_ua == "block" and enforce:
                        c["blocked"] += 1
                        self._by_rule["ua"] += 1
                        return self._forbidden

        # 4. Mirage decoys. A path the rule server asked to look at is passed on untouched, whatever else of the rule
        # server names it; a decoy path of the operator's own stays a decoy.
        tmap = L["tailored"]["map"]
        tl = tmap.get(pl) if tmap else None
        if tl is not None and tl[0] is not None and pl not in self.extra_decoys:
            if watch is not None and not test:
                watch.append(tl[0])
                watch.append(written != tl[0])
        elif self.mirage_mode != "off":
            kind = self.extra_decoys.get(pl)
            shown_as = pl
            if not kind and tl is not None:
                m_up = str(method or "GET").upper()
                for d_p, d_k, d_cs, d_m in tl[1]:
                    if (d_p == written or not d_cs) and m_up in d_m:
                        kind, shown_as = d_k, d_p
                        break
            if not kind:
                kind = L["dynamic_decoys"].get(pl) or _EDGE_DECOYS.get(pl)
            exact_decoy = bool(kind)
            if not kind and L["dynamic_prefixes"] and pl.startswith(L["dynamic_prefixes"]):
                kind = "env"
            if not kind and self._never_paths:
                kind = _never_path(pl)
                # An upload names a file of the sender's own.
                if kind and (str(method or "GET").upper() not in ("GET", "HEAD", "POST") or _NEVER_PREVIEW_RX.search(ua)
                             or _sent_by_browser(hdr)):
                    kind = ""
            if kind and self._may_act("decoy", a, sa, sc, ssc, pl, req, test):
                deceive = self.mirage_mode == "deceive"
                if not test:
                    # A request a browser assembled does not prove who wanted the file: a page on another site, or a
                    # post on this one, can make a visitor's browser ask for any path (an image link is enough). Such
                    # a request gets the decoy and is reported, and nobody is quarantined for it.
                    via_browser = _sent_by_browser(hdr)
                    self._seen("decoy_hit", sa, pl, f"{kind} (browser)" if via_browser else kind)
                    if via_browser:
                        self._cv["decoy_browser"] += 1
                    elif self._quarantine_ip(sa, self.quarantine_ttl, q_scope):
                        self._seen("quarantine", sa, pl, "decoy")
                    # The path is reported as written only when it is a decoy path itself; under a prefix rule the rest
                    # of the path is whatever the caller asked for, so it is shaped like every other reported path.
                    detail = {"path": shown_as[:120] if exact_decoy else shape_path(pl, self._path_words), "kind": kind,
                              "ua": ua[:160], "narrow": narrow or via_browser}
                    if via_browser:
                        detail["browser"] = True
                    cb = self._callback(pl, q) if self._chain is not None else None
                    if cb:
                        detail["cb"] = cb
                    sig = _header_shape(hdr) if self.cloud_enabled else ""
                    if sig:
                        detail["hdr_sig"] = sig
                    self._auto_event("decoy_hit", sa, detail)
                    self._record_probe("decoy_hit", method, host, pl, q, 200, sa, ua, sig)
                self._count("decoy", pl, hdr, test, deceive)
                if deceive:
                    if not test:
                        c["deceived"] += 1
                    return self._render_decoy(kind, sa, pl, mz is not None and not test and not narrow)
        c["passed"] += 1
        u = self._use
        if u["on"] and host and len(u["hosts"]) < _USAGE_MAX_HOSTS and host not in u["seen"]:
            self._usage_host(host)
        return None

    def _canary_used(self, canary, a, sa, sc, ssc, q_scope, narrow, pl, q, ua, hdr, req, test) -> bool:
        """What a canary that came back leads to (see _find_canary for the places). Returns True when the request is
        one to refuse: the canary stood in a credential header, a URL or another header, and the caller is not exempt."""
        if canary[1] == "cookie":
            if not test and self._may_act("canary", a, sa, sc, ssc, pl, req, test):
                self._cv["canary_seen"] += 1
                self._seen("canary_seen", sa, pl, "cookie")
            return False
        if not self._may_act("canary", a, sa, sc, ssc, pl, req, test):
            return False
        if test:
            return True
        issued = self._issued.get(canary[0][:12])
        # With the `chain` section in force a report also says which address the canary had been given to (its
        # mark, never the address), what kind of canary it is, and the call-back host if the request names one.
        tag = canary[0][12:13]
        # A planted canary was given to nobody: it names itself (the label the operator chose), never an address.
        planted = f"planted:{canary[0][13:] or '?'}" if tag == "t" else ""
        tie = None
        if self._chain is not None:
            orig = canary[0][:8] if tag in ("o", "p", "z") else (self._orig(issued) if issued else "")
            tie = {"orig": orig, "kind": "dlp" if tag in ("d", "p") else "maze" if tag == "z" else "decoy"} if orig else {}
            cb = self._callback(pl, q)
            if cb:
                tie["cb"] = cb
        if canary[1] == "credential":
            if self._quarantine_ip(sa, min(self.quarantine_ttl * 2, 86400.0), q_scope):
                self._seen("quarantine", sa, pl, "canary")
            self._seen("canary_trip", sa, pl, planted or ((f"issued to {'a requester' if self._mask_ips else issued}") if issued else "canary"))
            detail = {"path": shape_path(pl, self._path_words), "ua": ua[:160], "narrow": narrow}
            if tag in ("d", "p"):  # the canary is one that replaced a value in a response of this application
                detail["kind"] = "dlp"
            elif tag == "t":      # one the operator planted (its label stays here: it is in the local event only)
                detail["kind"] = "planted"
            if tie:
                detail.update(tie)
            self._auto_event("canary_trip", sa, detail)
        else:
            # Not proof that this caller is the one who took the canary: refuse this request, quarantine nobody.
            self._cv["canary_seen"] += 1
            self._seen("canary_seen", sa, pl, f"{canary[1]} ({planted})" if planted else canary[1])
            if canary[1] == "browser":
                # A canary in a credential header of a request a browser assembled: reported with that mark,
                # and without what ties addresses together (a visitor is not part of anything).
                if self.cloud_enabled:
                    detail = {"path": shape_path(pl, self._path_words), "where": "browser", "ua": ua[:160], "narrow": True, "browser": True}
                    if tag in ("d", "p"):
                        detail["kind"] = "dlp"
                    elif tag == "t":
                        detail["kind"] = "planted"
                    sig = _header_shape(hdr)
                    if sig:
                        detail["hdr_sig"] = sig
                    self._auto_event("canary_seen", sa, detail)
            elif canary[1] != "body" and tie and tie.get("orig") and not _sent_by_browser(hdr):
                # Otherwise reported to the rule server only when it ties two addresses together and no
                # browser assembled the request (a page can make a visitor's browser send a canary).
                self._auto_event("canary_seen", sa, {"path": shape_path(pl, self._path_words), "where": canary[1], "narrow": narrow, **tie})
        return True

    def is_decoy_credential(self, value, request=None) -> bool:
        """For the one place the engine cannot look into: a request body. Call it where your application has just
        refused a credential (a login, a token check): `if shield.is_decoy_credential(password, request): ...`. It
        answers whether the value holds a canary of this installation (one from a decoy, or one you planted). With
        the request as second argument, the caller is treated as if the value had arrived in a credential header: a
        tool's address is quarantined and reported; a request a browser assembled is reported only, because a page
        on another site can make a visitor's browser submit a form. In the plain form (a dict with `client_ip`) nobody
        is quarantined unless headers were handed in and could be read: without them (none given, an empty set, a
        form this engine cannot read) the use is reported and that is all. Without a request nothing happens besides
        the answer. Never raises. `request` is the request object of the framework (pass it as it is: a WSGI environ, an
        ASGI scope, a request of Flask, Django or Starlette), or a dict `{"client_ip": ..., "headers": ...,
        "path": ..., "client_scope": ...}` whose headers are any mapping or a list of pairs."""
        try:
            if not isinstance(value, str) or len(value) < 37:
                return False
            hit = self._canary_in(value[:_MAX_AUTH], [_CANARY_MAX_CHECKS, _CANARY_MAX_PREFIXES])
            if not hit:
                return False
            if request is None or self.disabled:
                return True
            try:
                self._decoy_credential_used(hit, request)
            except Exception:
                pass  # the answer stands
            return True
        except Exception:
            return False

    def _decoy_credential_used(self, hit: str, request) -> None:
        req = request
        for attr in ("environ", "META", "scope"):
            inner = getattr(request, attr, None)
            if isinstance(inner, dict):
                req = inner
                break
        if not isinstance(req, dict):
            return
        hook_req = req
        received = True     # a WSGI environ or an ASGI scope is the request as it was received
        if "REQUEST_METHOD" in req:        # WSGI
            hdr = {k[5:].replace("_", "-").lower(): str(v) for k, v in req.items() if isinstance(k, str) and k.startswith("HTTP_")}
            a, sc = self._resolve(req.get("REMOTE_ADDR", "") or "", hdr)
            path = req.get("PATH_INFO", "/") or "/"
        elif "type" in req and isinstance(req.get("headers"), (list, tuple)):   # ASGI
            hdr = _plain_headers(req["headers"])
            a, sc = self._resolve((req.get("client") or ("", 0))[0], hdr or {})
            path = req.get("path", "/") or "/"
        else:
            received = False    # the plain form is what the application put together
            hdr = _plain_headers(req.get("headers"))
            a = _parse_ip(req.get("client_ip"))
            sc = _parse_ip(req.get("client_scope")) if req.get("client_scope") else None
            path = str(req.get("path") or "/")
            if req.get("req") is not None:
                hook_req = req["req"]
        if a is None:
            return
        read = bool(hdr)
        hdr = hdr or {}
        pl = path.split("?", 1)[0][:_MAX_PATH].lower()
        sa = str(a)
        ssc = str(sc) if sc is not None else ""
        ua = hdr.get("user-agent", "")[:_MAX_UA]
        q_scope = ssc or (f"ua~{self._h('ua|' + ua)[:10]}" if self._ua_scope and ua else "")
        test = False
        if self._test_digest is not None:
            got = hdr.get("x-redme-shield-test")
            test = bool(got) and len(got) <= 256 and hmac.compare_digest(hashlib.sha256(got.encode("utf-8", "replace")).digest(), self._test_digest)
        # "body": in the plain form the headers were not handed in (or could not be read), so nothing says who sent
        # the request. A request as it was received and without a browser's markers was sent by a tool, however few
        # headers it carries.
        where = "body" if not read and not received else "browser" if _sent_by_browser(hdr) else "credential"
        if self._canary_used((hit, where), a, sa, sc, ssc, q_scope, bool(q_scope) and q_scope != sa, pl, "", ua, hdr, hook_req, test):
            self._count("canary", pl, hdr, test, self.mode == "enforce")

    def signup_risk(self, *, email=None, name=None, org=None, ip=None) -> dict:
        """For your own sign-up handler: does this registration look like a script that is testing the application?

            risk = shield.signup_risk(email=email, name=name, org=org, ip=client_ip)
            if risk["level"] == "high": ...   # ask for more before the account can do anything

        Returns `{"level": "none" | "review" | "high", "reasons": [...]}`. It is advice and nothing else: nobody is
        blocked, nothing is logged, reported or sent, and the middleware never calls it. Use `high` to ask for more
        (a confirmed address, a phone number, a person who looks) and `review` as a note for yourself; refuse a
        sign-up only if you decide to. Call it once for every sign-up, after you have validated the input and before
        the account is made, with the address of the client as your application knows it (not a raw X-Forwarded-For).

        Reasons: `timestamped_mailbox` (the mailbox holds the current Unix time; `high` on its own),
        `timestamped_mailbox_old` (a time of the last or next 30 days), `counter_echo` (a number of the mailbox stands
        again in the name or the organisation), `counter_shared` (another mailbox used that number within 24 hours),
        `test_wording` (a word of security testing, "PrivEsc", or "Victim" with a number), `address_burst` (at least
        two other mailboxes from the same IPv4 /24 or IPv6 /64 within 24 hours). Two reasons of different families (the
        mailbox, the wording, the network) make `high`, one family makes `review`; `counter_shared` with nothing but
        `address_burst` stays `review`. On a shared network one more reason is enough, so `high` also meets ordinary
        people: do not refuse anybody on it alone.

        What it remembers is kept in this process for 24 hours, at most 4,096 networks and 4,096 numbers, as keyed
        hashes only. Never raises: what cannot be read counts as absent."""
        try:
            if self.disabled:
                return {"level": "none", "reasons": []}
            return self._signup_judge(_signup_text(email, _MAX_EMAIL), (_signup_text(name, _SIGNUP_MAX_TEXT), _signup_text(org, _SIGNUP_MAX_TEXT)),
                                      email, _signup_ip(ip), int(self._signup_clock()))
        except Exception:
            return {"level": "none", "reasons": []}

    def _signup_judge(self, mail: str, fields: tuple, email, ip: str, now: int) -> dict:
        cut = mail.rfind("@")
        local = mail[:cut] if cut > 0 else ""
        base = local.partition("+")[0]
        fresh = False
        counters: list = []
        stamps = set()    # the runs that are an old time
        for run in _signup_runs(local):
            if len(run) in (10, 13):
                away = abs(now - int(run[:10]))
                fresh = fresh or away <= _SIGNUP_STAMP_S
                if away <= _SIGNUP_OLD_STAMP_S:
                    stamps.add(run)
            elif 5 <= len(run) <= 8 and len(counters) < _SIGNUP_MAX_COUNTERS and run not in counters and not _signup_ordinary(run):
                counters.append(run)
        # A name that is simply the mailbox's own name (a nickname, or a form that fills it in) repeats nothing.
        own = (_signup_plain(local), _signup_plain(base))
        echo = {run for f in fields if _signup_plain(f) not in own for run in _signup_runs(f) if run in counters}
        shared = set()
        burst = False
        if local:
            me = self._h("su|m|" + _signup_mailbox(email))[:24]
            a = _parse_ip(ip)
            net = "" if _is_protected_ip(a) else "4|%d" % (int(a) >> 8) if a.version == 4 else "6|%d" % (int(a) >> 64)
            keys = [(c, self._h("su|c|" + c)[:24]) for c in counters]
            net = net and self._h("su|n|" + net)[:24]
            with self._signup_lock:
                for c, k in keys:
                    if self._signup_others(self._signup_counters, k, me, now, 2) >= 1:
                        shared.add(c)
                burst = bool(net) and self._signup_others(self._signup_nets, net, me, now, 3) >= 2
        wording = set().union(*(_signup_wording(f) for f in (*fields, local)))
        old = set() if fresh else stamps
        found = (("timestamped_mailbox", fresh), ("timestamped_mailbox_old", old), ("counter_echo", echo),
                 ("counter_shared", shared), ("test_wording", wording), ("address_burst", burst))
        # Two families make high. Not a shared number and a burst alone: the same few people are behind both. And not a
        # role and the mailbox when both reasons are the same number ("victim" and its own number, repeated).
        box = old | echo | shared
        high = fresh or (wording and (burst or (box and len(wording | box) > 1))) or (burst and (old or echo))
        reasons = [r for r, hit in found if hit]
        return {"level": "high" if high else "review" if reasons else "none", "reasons": reasons}

    @staticmethod
    def _signup_others(table: dict, key: str, me: str, now: int, keep: int) -> int:
        """Notes that the mailbox `me` was seen under `key`, and returns how many other mailboxes were within the
        window (counted up to `keep`, the number of latest mailboxes that are kept). Called under the lock."""
        others = [e for e in table.pop(key, ()) if e[0] != me and abs(now - e[1]) < _SIGNUP_WINDOW_S]
        while table:
            oldest = next(iter(table))
            if len(table) < _SIGNUP_MAX_ENTRIES and abs(now - table[oldest][0][1]) < _SIGNUP_WINDOW_S:
                break
            del table[oldest]
        table[key] = [(me, now), *others[:keep - 1]]
        return len(others)

    def _q_wide_stats(self, now_m: float) -> dict:
        """How many whole networks are quarantined at this moment, by size."""
        live = [k for k, exp in list(self._wide_quarantine.items()) if exp > now_m]
        n56 = sum(1 for k in live if k.endswith("/56"))
        return {"56": n56, "48": len(live) - n56}

    def stats(self) -> dict:
        """A snapshot for dashboards, `npx redme-shield doctor`, and the observe -> enforce decision."""
        c = self._c
        n = min(c["sample_n"], 512)
        srt = sorted(self._samples[:n])

        def pick(p):
            return round(srt[min(n - 1, int(n * p))], 2) if n else None

        cl = self._cloud
        now = time.monotonic()
        wb = c["would_block"]
        return {
            "sdk": f"py/{SDK_VERSION}",
            "mode": self.mode,
            "mirage_mode": self.mirage_mode,
            "disabled": self.disabled,
            "uptime_s": round(now - self._started),
            "requests": c["requests"],
            "passed": c["passed"],
            "blocked": c["blocked"],
            "deceived": c["deceived"],
            "by_rule": dict(self._by_rule),
            "observe": {
                "would_block": wb,
                "by_rule": dict(self._would_by_rule),
                "top_paths": [{"path": p, "n": k} for p, k in sorted(self._top_paths.items(), key=lambda kv: -kv[1])[:10]],
                "likely_legit": c["likely_legit"],
                "likely_legit_pct": round(c["likely_legit"] / wb * 100, 1) if wb else 0,
            },
            "recent": list(self._recent),
            "scanner_ua": self._cv["scanner_ua"],
            "headless_ua": self._cv["headless_ua"],
            "canary_seen": self._cv["canary_seen"],
            "decoy_browser": self._cv["decoy_browser"],  # decoys given to a request a browser sent (nobody was quarantined for it)
            "bursts": self._cv["bursts"],
            "suppressed_events": self._vis["suppressed"],
            "canary": {"seeded": self._seeded or bool(self._sec)},
            "protected_hits": c["protected_hits"],
            "allowlisted": c["allowlisted"],
            "test_requests": c["tests"],
            "overhead": {"samples": n, "p50_us": pick(0.5), "p99_us": pick(0.99), "max_us": round(srt[-1], 2) if n else None},
            "quarantine": {"ips": len(self._local_quarantine), "scoped": len(self._scoped_quarantine), "ttl_s": self.quarantine_ttl},
            "quarantine_wide": self._q_wide_stats(now),
            "fleet": {"enabled": self._fleet_on, "addresses": len(self._fleet), "refused": self._fleet_n["refused"]},
            "dlp": {"enabled": self._dlp_on, "local": self._dlp_cap, "mode": self._dlp.mode if self._dlp is not None else "off",
                    "rules": self._dlp.rules if self._dlp is not None else 0, "env_values": self._dlp_vault.size if self._dlp_vault is not None else 0,
                    "env_names_refused": self._dlp_vault.refused if self._dlp_vault is not None else 0, "env_needs_names": self._dlp_env_all, "env_swap": self._dlp_env_swap,
                    "responses": self._dlp_n["scanned"], "hits": self._dlp_n["hits"], "swapped": self._dlp_n["swapped"],
                    "swapped_untracked": self._dlp_n["untracked"], "masked": self._dlp_n["masked"], "partial": self._dlp_n["partial"],
                    "skipped": dict(self._dlp_n["skipped"]), "by_class": dict(self._dlp_n["by_class"])},
            "maze": {"enabled": self._maze_on, "local": self._maze_cap, "mode": self._maze["mode"] if self._maze is not None else "off",
                     "templates": self._maze["templates"] if self._maze is not None else 0, "prefix": self._maze["prefix"] if self._maze is not None else None,
                     "limits": dict(self._maze["lim"]) if self._maze is not None else dict(self._maze_local),
                     "served": self._mz["served"], "bytes": self._mz["bytes"], "refused_cap": self._mz["refused"], "observed": self._mz["observed"],
                     "rotations": self._mz["rotated"], "active": self._mz["active"], "sessions": len(self._mz["sess"])},
            "chain": {"enabled": self._chain_on, "active": self._chain is not None, "suffixes": len(self._chain["oast"]) if self._chain is not None else 0,
                      "callbacks": self._chain_n["callbacks"]},
            "crawlers": self._crawler_stats(),
            "client_ip": {"observed": {"single_hop": self._obs["single"], "chain": self._obs["chain"], "distinct_clients": len(self._obs["distinct"]), "cdn_headers": self._obs["cdn"]}, "explicit": self._explicit_proxy, "trust_proxy": self.trust_proxy, "hops": self.trust_proxy_hops,
                          "trusted_proxies": len(self._trusted_proxies) if self._trusted_proxies is not None else 0,
                          "header": self.client_ip_header or None},
            "cloud": {
                "enabled": self.cloud_enabled,
                "state": cl["state"],
                "consecutive_failures": cl["fails"],
                "paused_for_s": round(max(0.0, cl["paused_until"] - now), 1),
                "last_ok_ago_s": round(now - cl["last_ok"]) if cl["last_ok"] else None,
                "lists_age_s": round(now - cl["lists_ok"]) if cl["lists_ok"] else None,
                "lists_expired": cl["lists_expired"],
                "signed_lists": cl["signed_lists"],
                "clock_skew_s": cl["skew_s"],
                "rejected_rules": self._lists["rejected"],
                "dropped_events": c["dropped_events"],
                "policy": self._policy_stats(),
                "usage": {"enabled": self._use["on"], "reports": self._use["sent"]},
                "tailored": {"enabled": self._tailored_on, "watch": self._lists["tailored"]["watch"], "decoys": self._lists["tailored"]["decoys"],
                             "rejected": self._lists["tailored"]["rejected"], "observed": self._tailored_n["observed"]},
            },
            "warnings": sorted(self._warned - {"rules_rejected"}),  # that one is a note, counted in cloud.rejected_rules
        }

    def _record_probe(self, stage: str, method: str, host: str, path: str, query: str,
                      status_code: int, client_ip: str | None, ua: str, sig: str = "") -> None:
        if not self.cloud_enabled:
            return
        now = int(time.time())
        a = _parse_ip(client_ip)
        if a is not None and _is_protected_ip(a):
            return  # loopback, private and link-local clients (local tests, health checks) are not reported
        cip = str(a) if a else ""
        p_clean = shape_path(path, self._path_words)
        # One report per minute for the same address, stage, method, path and status; repeats are counted.
        same = (now // 60, cip, stage, method, p_clean, status_code)
        with self._lock:
            waiting = self._pending_probes.get(same)
            if waiting is not None:
                waiting["n"] += 1
                return
            if len(self._pending_probes) >= 256:
                del self._pending_probes[next(iter(self._pending_probes))]
            self._pending_probes[same] = {
                "ts": now, "n": 1, "ip": cip, "stage": stage, "method": (method or "GET")[:10],
                "host": (host or "")[:120], "path": p_clean, "query_keys": _scrub_query_keys(query),
                "status_code": int(status_code or 0), "ua": (ua or "")[:180],
            }
            if sig:
                self._pending_probes[same]["hdr_sig"] = sig

    def _record_watch(self, watch: list, method: str, status: int, client_ip: str | None, hdr: dict) -> None:
        """What the application answered on a path the rule server asked to look at: the path as the server wrote it
        (never as it was requested), whether the request differed from it in letter case, the method and the class
        of the status. One line per address, method, path and class a minute; such lines take at most a quarter of
        the queue. An installation that sends no path words (`telemetry_paths="shape"`) sends none of these."""
        if not self.cloud_enabled or not self._path_words:
            return
        a = _parse_ip(client_ip)
        if a is None or _is_protected_ip(a):
            return
        sc = int(status or 0)
        cls, code = ("2xx", 200) if 200 <= sc < 300 else ("3xx", 300) if 300 <= sc < 400 else ("auth", 401) if sc in (401, 403) else ("404", 404) if sc == 404 else ("other", 500)
        now = int(time.time())
        cip = str(a)
        m = str(method or "GET").upper()[:10]
        same = (now // 60, cip, "decoy_observe", m, watch[0], cls, bool(watch[1]))
        with self._lock:
            waiting = self._pending_probes.get(same)
            if waiting is not None:
                waiting["n"] += 1
                return
            if sum(1 for it in self._pending_probes.values() if it["stage"] == "decoy_observe") >= 64:
                self._tailored_n["dropped"] += 1
                return
            if len(self._pending_probes) >= 256:
                del self._pending_probes[next(iter(self._pending_probes))]
            self._tailored_n["observed"] += 1
            line = {"ts": now, "n": 1, "ip": cip, "stage": "decoy_observe", "method": m, "path": watch[0], "cv": bool(watch[1]),
                    "status_class": cls, "status_code": code, "ua": str(hdr.get("user-agent", ""))[:180]}
            sig = _header_shape(hdr)
            if sig:
                line["hdr_sig"] = sig
            self._pending_probes[same] = line

    # ---- cloud link ----------------------------------------------------------------------------------------------

    def _cloud_ready(self) -> bool:
        cl = self._cloud
        return self.cloud_enabled and time.monotonic() >= cl["paused_until"] and cl["state"] not in ("degraded", "auth_failed")

    def _cloud_ok(self) -> None:
        cl = self._cloud
        was = cl["state"]
        cl["fails"] = 0
        cl["last_ok"] = time.monotonic()
        cl["state"] = "ok"
        if was in ("degraded", "auth_failed"):
            self._warned.difference_update(("cloud_degraded", "cloud_auth", "cloud_recovered"))
            self._log("info", "cloud_recovered", "Cloud connection recovered; rule updates and telemetry resumed.")
            self._notify({"type": "cloud_recovered"})

    def _cloud_fail(self, kind: str, detail) -> None:
        cl = self._cloud
        if kind == "rate_limited":
            # Being rate limited is not an outage: wait as told, keep every local rule, and do not count a failure.
            cl["paused_until"] = time.monotonic() + float(detail)
            self._notify({"type": "cloud_paused", "s": float(detail)})
            return
        if kind == "auth":
            if cl["state"] != "auth_failed":
                cl["state"] = "auth_failed"
                sk = cl["skew_s"]
                skew = f" This host's clock differs from the server by {sk}s, which invalidates request signatures." if sk is not None and abs(sk) > 120 else ""
                self._log("warn", "cloud_auth", f"Cloud rejected the signed request (HTTP {detail}). Local rules stay active; rule updates and telemetry are paused.{skew} Check REDME_SHIELD_KEY_ID / REDME_SHIELD_SECRET with `npx redme-shield doctor`.")
                self._notify({"type": "cloud_degraded", "reason": "auth"})
            cl["fails"] += 1
            return
        cl["fails"] += 1
        if cl["fails"] >= 3 and cl["state"] != "degraded":
            cl["state"] = "degraded"
            self._warned.discard("cloud_recovered")
            self._log("warn", "cloud_degraded", f"Cloud unreachable ({detail}). Local decoys, canaries, quarantine and the last received lists stay enforced; telemetry is paused and the connection is re-tested with backoff.")
            self._notify({"type": "cloud_degraded", "reason": str(detail)})

    # ---- follow-up pages -----------------------------------------------------------------------------------------

    def _maze_apply(self, value: dict) -> None:
        """A validated `maze` section comes into force at the lower of the local setting and the mode it names, with
        every limit the lowest of the local value, the policy's and the fixed maximum."""
        mode = _MAZE_MODES[min(_MAZE_MODES.index(self._maze_cap), _MAZE_MODES.index(value["mode"]))]
        if mode == "off":
            self._maze = None
            return
        lim = {k: min(self._maze_local[k], value["limits"].get(k, self._maze_local[k]), _MAZE_LIMITS[k][1]) for k in _MAZE_LIMITS}
        # A central address is used only when it is on the rule server this engine is connected to.
        origin = ""
        try:
            u = urllib.parse.urlsplit(self.base)
            if u.scheme == "https" and u.hostname:
                host = u.hostname.lower()
                if ":" in host:
                    host = f"[{host}]"
                origin = f"https://{host}" + (f":{u.port}" if u.port and u.port != 443 else "")
        except Exception:
            origin = ""
        central = [u for u in value["central"] if _MAZE_CENTRAL_RX.fullmatch(u).group(1) == origin] if origin else []
        # Which page descriptions answer a link of each layer: the layer itself, else the nearest lower one, else the
        # nearest higher one. [0] where a response cannot be written piece by piece (no slow download), [1] where it can.
        slow = lim["drip_ms"] >= 1000 and (lim["drip_ms"] * lim["drip_bps"]) // 1000 >= 1
        pick = []
        for stream in (False, slow):
            out: list = [[], [], [], [], []]
            for layer in range(1, 5):
                for cand in [layer] + list(range(layer - 1, 0, -1)) + list(range(layer + 1, 5)):
                    c = [t for t in value["tpl"] if t["layer"] == cand and t["st"] in ("any", self._mz_stack) and (stream or t["shape"] != "drip")]
                    if c:
                        out[layer] = c
                        break
            pick.append(out)
        b = hmac.new(self._ck, b"maze-prefix", hashlib.sha256).digest()
        w1 = _MAZE_PATH_WORDS[b[0] % len(_MAZE_PATH_WORDS)]
        w2 = _MAZE_PATH_WORDS[b[1] % len(_MAZE_PATH_WORDS)]
        prefix = f"/{w1}/{w2}/"
        self._maze = {"mode": mode, "salt": value["salt"], "notice": value["notice"], "words": value["words"], "central": central, "lim": lim,
                      "pick": pick, "slow": slow, "templates": len(value["tpl"]), "prefix": prefix, "plen": len(prefix), "w1": w1, "w2": w2,
                      "starts_s": min(_MAZE_STARTS_PER_S, -(-lim["global_min"] // 6))}

    def _maze_try(self, section, mode: str = "on", stack: str = "python", chain=None) -> dict:
        """For tests: puts a `maze` section in force the way a signed policy would, without a rule server. `mode` is
        the local setting, `stack` the runtime mark page descriptions are chosen by. Returns {reason} when the
        section is refused, else {mode, prefix} (mode 'off' when the local setting or the section switches it off)."""
        v = _validate_maze(section)
        if "reason" in v:
            return {"reason": v["reason"]}
        self._maze_cap = mode if mode in _MAZE_MODES else "off"
        self._mz_stack = stack
        self._maze_apply(v["value"])
        if chain:
            c = _validate_chain(chain)
            if "reason" in c:
                return {"reason": c["reason"]}
            self._chain = {"oast": tuple(c["value"]["oast"])}
        return {"mode": self._maze["mode"] if self._maze is not None else "off", "prefix": self._maze["prefix"] if self._maze is not None else None}

    def _maze_drip_head(self, drip: dict, n: int) -> bytes:
        """For tests: the first `n` bytes a slow download decided by decide_request() would send."""
        return _MazeRng(drip["seed"]).take(n)

    def _maze_token(self, t: int, orig: str, sid: str, layer: int, cur: int) -> str:
        """A link: `<issued (8 hex, Unix seconds)><mark of the address (8)><session (8)><layer (1)><cursor (6 hex)><mac (16)>`."""
        head = "%08x%s%s%d%06x" % (t, orig, sid, layer, cur)
        return head + self._h("mt|" + head)[:16]

    def _maze_parse(self, pl: str, at: int):
        seg = pl[at:at + _MAZE_TOKEN_LEN]
        if not _MAZE_TOKEN_RX.fullmatch(seg):
            return None
        if len(pl) > at + _MAZE_TOKEN_LEN and not _MAZE_TAIL_RX.fullmatch(pl[at + _MAZE_TOKEN_LEN:]):
            return None
        head = seg[:31]
        if not hmac.compare_digest(seg[31:], self._h("mt|" + head)[:16]):
            return None
        return {"t": int(head[:8], 16), "orig": head[8:16], "sid": head[16:24], "layer": ord(head[24]) - 48, "cur": int(head[25:31], 16), "head": head}

    def _maze_link(self, mz: dict, k: str, ip: str, path: str) -> str:
        """The line a decoy gets: a link signed for the address the decoy is given to, with the time it was given."""
        t = int(self._mz_wall())
        sid = self._h(f"ms|{ip}|{path}|{t}")[:8]
        href = mz["prefix"] + self._maze_token(t, self._orig(ip), sid, 1, int(self._h("mc|" + sid)[:6], 16))
        lead = _MAZE_DECOY_LINK[k]
        return f"{mz['w1'].upper()}_{mz['w2'].upper()}_URL={href}\n" if lead == "=" else f"{lead}{mz['w1']} {mz['w2']}: {href}\n"

    def _maze_tell(self, kind: str, ip: str, tok: dict, layer: int, sess, now: float, observe: bool) -> None:
        """Told to `on_event` and reported, at most once per address in ten seconds: which link, how far, how much so
        far. Nothing of a page is part of it. These reports have a budget of their own (10, one more a second), so
        that they cannot use up the budget of decoy and canary reports."""
        N = self._mz
        key = f"{kind}|{ip}"
        last = N["told"].get(key)
        if last is not None and now - last < 10.0:
            return
        if len(N["told"]) >= 1024:
            N["told"].clear()
        N["told"][key] = now
        shown = ip
        if self._mask_ips and ip:
            shown = re.sub(r"\.\d+$", ".x", ip) if ":" not in ip else ":".join(ip.split(":")[:3]) + "::x"
        evt = {"type": kind, "ip": shown, "session": tok["sid"], "layer": layer, "requests": sess[0] if sess else 0}
        if observe:
            evt["mode"] = "observe"
        self._notify(evt)
        N["tokens"] = min(10.0, N["tokens"] + (now - N["refill"]))
        N["refill"] = now
        if N["tokens"] < 1.0 or not self.cloud_enabled or not self._cloud_ready():
            if self.cloud_enabled:
                self._c["dropped_events"] += 1
            return
        N["tokens"] -= 1.0
        detail = {"orig": tok["orig"], "sid": tok["sid"], "layer": layer, "n": sess[0] if sess else 0, "b": sess[1] if sess else 0,
                  "s": max(0, int(round(now - sess[2]))) if sess else 0, "narrow": False}
        if observe:
            detail["mode"] = "observe"
        self.event(kind, ip=ip, detail=detail)

    def _maze_session(self, sid: str, now: float) -> list:
        sessions = self._mz["sess"]
        sess = sessions.get(sid)
        if sess is None:
            if len(sessions) >= _MAZE_TRACK:
                sessions.pop(next(iter(sessions)), None)
            sess = sessions[sid] = [0, 0, now]   # pages, bytes, first seen
        return sess

    def _maze_gate(self, mz: dict, method: str, pl: str, a, sa: str, sc, ssc: str, narrow: bool, req, test: bool, stream: bool):
        """Decides a request under the path of the follow-up pages. Returns a page, the ordinary refusal when a limit
        is reached, or None: the request goes on as if this did not exist (which, for a quarantined address, is the
        ordinary refusal one step later)."""
        tok = self._maze_parse(pl, mz["plen"])
        if tok is None or test:
            return None
        wall = int(self._mz_wall())
        if tok["t"] > wall + 300 or wall - tok["t"] > _MAZE_TOKEN_TTL_S:
            return None
        # The same order as every rule: private addresses, the allow-list, known crawlers and `is_protected` callers first.
        if a is None or _is_protected_ip(a) or not self._may_act("maze", a, sa, sc, ssc, pl, req, False):
            return None
        N = self._mz
        now = self._mz_clock()
        if narrow:
            return None
        own = tok["orig"] == self._orig(sa)
        # Quarantined here, or (the link being this address's own and younger than a quarantine lasts) by the worker that signed it.
        held = self._q_live(a, sa) or (own and wall - tok["t"] < (120.0 if self._escalate else self.quarantine_ttl))
        if not held:
            # Not a quarantined address. When the link was signed for another address, that is worth a report; nothing else happens.
            if not own:
                N["rotated"] += 1
                self._maze_tell("maze_rotate", sa, tok, tok["layer"], N["sess"].get(tok["sid"]), now, False)
            return None
        if method != "GET" and method != "HEAD":
            return None
        with self._lock:
            sess = self._maze_session(tok["sid"], now)
        if not own:
            N["rotated"] += 1
            self._maze_tell("maze_rotate", sa, tok, tok["layer"], sess, now, False)
        if mz["mode"] != "on" or self.mode != "enforce" or self.mirage_mode != "deceive":
            N["observed"] += 1
            sess[0] += 1
            self._maze_tell("maze_step", sa, tok, tok["layer"], sess, now, True)
            return None
        # Limits, cheapest first. Over any of them: the ordinary refusal.
        lim = mz["lim"]
        with self._lock:
            sec, minute = N["second"], N["minute"]
            if now - sec[0] >= 1.0:
                sec[0], sec[1] = now, 0
            if now - minute[0] >= 60.0:
                minute[0], minute[1] = now, 0
            per = N["per_ip"].get(sa)
            if per is None or now - per[0] >= 60.0:
                if per is None and len(N["per_ip"]) >= _MAZE_TRACK:
                    N["per_ip"].pop(next(iter(N["per_ip"])), None)
                per = N["per_ip"][sa] = [now, 0]
            ok = sec[1] < mz["starts_s"] and minute[1] < lim["global_min"] and per[1] < lim["per_ip_min"] and sess[0] < lim["session_reqs"]
            if ok:
                # counted before the page is written, so that requests arriving together cannot all pass
                sec[1] += 1
                minute[1] += 1
                per[1] += 1
                sess[0] += 1
        page = None
        if ok:
            page = _maze_render(
                mz, tok, bool(stream and mz["slow"]),
                lambda label: hmac.new(self._ck, label.encode("utf-8"), hashlib.sha256).digest(),
                lambda frm, layer, cur: self._maze_token(frm["t"], frm["orig"], frm["sid"], layer, cur),
                lambda x3: self._canary_for(sa, "2", x3), self._decoy_world()["words"])
            if page is not None and "drip" in page and method == "GET":
                # Counted as in progress from here on (the ASGI middleware releases it when the response is over).
                with self._lock:
                    if N["active"] >= lim["conc"]:
                        page = None
                    else:
                        N["active"] += 1
                        page["drip"]["held"] = True
            if page is None:
                with self._lock:
                    sec[1] -= 1
                    minute[1] -= 1
                    per[1] -= 1
                    sess[0] -= 1
        if page is None:
            N["refused"] += 1
            N["win"]["refused_cap"] += 1
            return self._forbidden
        size = page["drip"]["total"] if "drip" in page else len(page["body"])
        sess[1] += size
        N["served"] += 1
        N["win"]["served"] += 1
        if "drip" not in page:
            N["bytes"] += size
            N["win"]["bytes"] += size
        self._maze_tell("maze_step", sa, tok, page["layer"], sess, now, False)
        if "drip" in page:
            d = _decision(200, page["content_type"], b"", list(_MAZE_HEADERS) + [("Content-Disposition", f'attachment; filename="{page["label"]}"')])
            d.drip = page["drip"]
            return d
        return _decision(200, page["content_type"], page["body"], list(_MAZE_HEADERS))

    def _callback(self, pl: str, q: str):
        """The call-back host in an attack request (see callback_host), counted."""
        try:
            cb = callback_host(pl, q, self._chain["oast"])
        except Exception:
            cb = None
        if cb:
            self._chain_n["callbacks"] += 1
        return cb

    def _dlp_build(self, value: dict, mode: str, vault, env_swap=None) -> _DlpEngine:
        if self._dlp_key is None:
            self._dlp_key = hmac.new(self._ck, b"redme-shield/v1/dlp-fill", hashlib.sha256).digest()
        eng = _DlpEngine(value, mode, self._dlp_key, self._pfx_u, self._canary_in, lambda ip: self.mint_canary(ip, "dlp"), vault, self._dlp_allow, self._dlp_local, self._dlp_ct_may,
                          self._dlp_env_swap if env_swap is None else env_swap)
        eng.skipped = self._dlp_n["skipped"]
        return eng

    def _dlp_apply(self, value: dict) -> None:
        """A validated `dlp` section comes into force at the lower of the local setting and the mode it names."""
        mode = _DLP_MODES[min(_DLP_MODES.index(self._dlp_cap), _DLP_MODES.index(value["mode"]))]
        if mode == "swap" and self.mode != "enforce":
            mode = "detect"   # an engine that only observes changes no response: values are counted, never replaced
        self._dlp = None if mode == "off" else self._dlp_build(value, mode, self._dlp_vault)

    def _dlp_try(self, section, pieces, mode: str = "swap", ip: str = "", env=None, clock=None, release_after=(), env_names=None, env_swap=True) -> dict:
        """Runs the response check over `pieces` (bytes) the way the middleware does, without a server: for tests.
        `section` is a `dlp` policy section as the rule server sends it, `mode` the local setting."""
        v = _validate_dlp(section)
        if "reason" in v:
            return {"reason": v["reason"]}
        eff = _DLP_MODES[min(_DLP_MODES.index(mode), _DLP_MODES.index(v["value"]["mode"]))]
        if eff == "off":
            return {"out": list(pieces), "hits": [], "why": "off", "partial": 0}
        if env and env_names is None:
            env_names = [k for k in env if _DLP_ENV_SECRETISH_RX.search(str(k))]
        eng = self._dlp_build(v["value"], eff, _DlpVault(env, (), env_names) if env else None, env_swap)
        st = eng.begin(ip, clock) if clock else eng.begin(ip)
        out: list = []
        hits: list = []

        def note() -> None:
            if st.found:
                hits.extend(st.found.values())
                st.found = None

        for idx, p in enumerate(pieces):
            out.append(eng.feed(st, p, False))
            note()
            if idx in release_after:
                c = eng.release(st)
                if c:
                    out.append(c)
        last = eng.feed(st, b"", True)
        if last:
            out.append(last)
        note()
        return {"out": out, "hits": hits, "why": st.why, "partial": st.partial}

    def _dlp_begin(self, method: str, path: str, hdr: dict):
        """The engine to use for the response to this request, or None when the response is not looked at whatever
        it turns out to be: the check is off, a HEAD request, an excluded path or a request with the test token.
        (An `Upgrade` header of the request decides nothing, and neither does the extension of the path: whoever
        sends the request could switch the check off with either. See _dlp_target for static files.)"""
        eng = self._dlp
        if eng is None or method == "HEAD":
            return None
        # An excluded path counts only in a settled form (see _UNSETTLED_PATH_RX) and within the length limit.
        pl = path or "/"
        if eng.skip and len(pl) <= _MAX_PATH:
            pl = pl.lower()
            if pl.startswith(eng.skip) and not _UNSETTLED_PATH_RX.search(pl):
                return None
        if self._test_digest is not None:
            got = hdr.get("x-redme-shield-test")
            if got and len(got) <= 256 and hmac.compare_digest(hashlib.sha256(got.encode("utf-8", "replace")).digest(), self._test_digest):
                return None
        return eng

    def _dlp_start(self, eng: _DlpEngine, ip: str) -> _DlpState:
        n = self._dlp_n
        n["scanned"] += 1
        n["win"]["scanned"] += 1
        return eng.begin(ip)

    def _dlp_after(self, st: _DlpState, path: str, status: int) -> None:
        """Bookkeeping after a piece was looked at. Never raises."""
        try:
            if st.found:
                self._dlp_note(st, (path or "/")[:_MAX_PATH].lower(), status)
            if st.done and not st.counted:
                st.counted = True
                n = self._dlp_n
                if st.why == "budget":
                    n["win"]["skipped_budget"] += 1
                if st.why in n["skipped"]:
                    n["skipped"][st.why] += 1
        except Exception:
            pass

    def _dlp_note(self, st: _DlpState, pl: str, status: int) -> None:
        """What a response check found: counted, told to `on_event` and reported, at most once per rule and path
        shape in ten minutes. Neither the value nor the address the response went to is part of any of it."""
        n = self._dlp_n
        shape = shape_path(pl, False)
        if not _DLP_SHAPE_RX.fullmatch(shape):
            shape = "/"
        now = time.monotonic()
        for h in st.found.values():
            n["hits"] += h["n"]
            n["win"]["hits"] += h["n"]
            if h["act"] == "swap":
                n["swapped"] += h["n"]
                n["win"]["swapped"] += h["n"]
            elif h["act"] == "untracked":
                n["untracked"] += h["n"]
                n["win"]["swapped"] += h["n"]
            elif h["act"] == "mask":
                n["masked"] += h["n"]
            n["by_class"][h["cls"]] = n["by_class"].get(h["cls"], 0) + h["n"]
            key = (h["rule"], h["act"], shape)
            e = self._dlp_seen.get(key)
            if e is None:
                if len(self._dlp_seen) >= 256:
                    self._dlp_seen.clear()
                e = self._dlp_seen[key] = [float("-inf"), 0]
            e[1] += h["n"]
            if now - e[0] < 600.0:
                continue
            e[0] = now
            count, e[1] = min(e[1], 1_000_000), 0
            self._notify({"type": "dlp_hit", "class": h["cls"], "rule": h["rule"], "act": h["act"], "n": count, "path": _event_path(pl), "status": status})
            if not self.cloud_enabled:
                continue
            self._ev_tokens = min(20.0, self._ev_tokens + (now - self._ev_refill))
            self._ev_refill = now
            if self._ev_tokens < 1.0 + _EV_RESERVE or not self._cloud_ready():
                self._c["dropped_events"] += 1
                continue
            self._ev_tokens -= 1.0
            self.event("dlp_hit", detail={"class": h["cls"], "rule": h["rule"], "act": h["act"], "n": count, "status": status, "path": shape})
        st.found = None

    def _auto_event(self, kind: str, ip: str, detail: dict) -> None:
        """Automatic telemetry (decoy / canary hits) is coalesced per address and budgeted, so a probe flood can never
        turn this process into a request cannon or exhaust the workspace's cloud rate limit."""
        if not self.cloud_enabled:
            return
        _a = _parse_ip(ip)
        if _a is not None and _is_protected_ip(_a):
            return  # nothing is reported about loopback, private and link-local clients
        now = time.monotonic()
        key = f"{kind}|{ip}"
        last = self._ev_seen.get(key)
        if last is not None and now - last < 10.0:
            return
        if len(self._ev_seen) >= 1024:
            self._ev_seen.clear()
        self._ev_seen[key] = now
        self._ev_tokens = min(20.0, self._ev_tokens + (now - self._ev_refill))
        self._ev_refill = now
        # The last tokens are kept for the report of a canary replay, so that a flood of other reports (decoy hits
        # from many addresses, for instance) cannot keep it from being sent.
        if self._ev_tokens < (1.0 if kind == "canary_trip" else 1.0 + _EV_RESERVE) or not self._cloud_ready():
            self._c["dropped_events"] += 1
            return
        self._ev_tokens -= 1.0
        self.event(kind, ip=ip, detail=detail)

    def event(self, kind: str, *, ip: str | None = None, account: dict | None = None,
              detail: dict | None = None, wait: bool = False) -> dict | None:
        allow = {"verdict": "allow", "fail_open": True}
        if not self.cloud_enabled:
            return dict(allow) if wait else None
        a = _parse_ip(ip)
        ev = {
            "kind": str(kind)[:64],
            "ip": str(a) if a else None,
            "account": account or {},
            "detail": detail or {},
            "sdk": f"py/{VERSION}",
        }
        if not wait:
            if not self._cloud_ready():
                self._c["dropped_events"] += 1
                return None
            try:
                self._q.put_nowait(ev)
            except queue.Full:
                self._c["dropped_events"] += 1
            return None
        # Synchronous verdict. When the cloud cannot answer (down, rate limited, slow) the caller is never stalled
        # and never left without the rules this process already holds: a local list hit still answers "block".
        if self._cloud_ready():
            try:
                raw = self._call("POST", "/v1/events", json.dumps(ev).encode(), timeout=self.timeout)
                return json.loads(raw) if raw else allow
            except Exception as e:
                self._failed("event", e)
        try:
            email = (account or {}).get("email") if isinstance(account, dict) else None
            if self.blocked(ip=ip, email=email if isinstance(email, str) else None):
                return {"verdict": "block", "fail_open": True, "local": True}
        except Exception:
            pass
        return allow

    def _call(self, method: str, path: str, body: bytes = b"", timeout: float = 4.0, etag: str | None = None, probe: bool = False) -> bytes | None:
        return self._call2(method, path, body, timeout, etag, probe)[0]

    def _call2(self, method: str, path: str, body: bytes = b"", timeout: float = 4.0, etag: str | None = None, probe: bool = False, mark_ok: bool = True,
               caps: bool = False, aux: bool = False):
        # `caps` adds the capability header (rule updates only). `aux` marks a call whose outcome must not change the
        # connection state: a failed usage report never pauses rule updates or events.
        if not probe and time.monotonic() < self._cloud["paused_until"]:
            raise RuntimeError("cloud_paused")
        # Request signature: HMAC-SHA256 over time, nonce, method, path and the body's SHA-256, one per line.
        ts = str(int(time.time()))
        nonce = secrets.token_hex(16)
        signed = f"{ts}\n{nonce}\n{method}\n{path}\n{hashlib.sha256(body).hexdigest()}"
        sig = hmac.new(self._sec.encode(), signed.encode(), hashlib.sha256).hexdigest()
        headers = {
            "content-type": "application/json",
            "x-shield-key": self.key_id,
            "x-shield-ts": ts,
            "x-shield-nonce": nonce,
            "x-shield-sig": sig,
            "user-agent": f"redmeshield-py/{VERSION} sdk/{SDK_VERSION}",
        }
        if etag:
            headers["if-none-match"] = etag
        if caps and self._caps:
            headers["x-shield-caps"] = self._caps
        req = urllib.request.Request(self.base + path, data=body if method == "POST" else None, method=method, headers=headers)
        try:
            with _OPENER.open(req, timeout=timeout) as resp:
                self._note_skew(resp.headers)
                data = resp.read(_MAX_RESP_BYTES + 1)
                if len(data) > _MAX_RESP_BYTES:
                    raise RuntimeError(f"response larger than {_MAX_RESP_BYTES} bytes")
                # Optional response authentication (servers that send it): HMAC over our nonce + status + body hash.
                rsig = resp.headers.get("x-shield-resp-sig") or ""
                signed = False
                if rsig:
                    want = hmac.new(self._sec.encode(), f"resp\n{nonce}\n{resp.status}\n{hashlib.sha256(data).hexdigest()}".encode(), hashlib.sha256).hexdigest()
                    if not hmac.compare_digest(str(rsig).encode("utf-8", "replace"), want.encode()):
                        if not aux:
                            self._cloud_fail("http", "bad response signature")
                        raise RuntimeError("bad_response_signature")
                    signed = True
                if mark_ok and not aux:
                    self._cloud_ok()
                return data, signed
        except urllib.error.HTTPError as e:
            if aux:
                try:
                    e.close()
                except Exception:
                    pass
                raise
            self._note_skew(e.headers)
            if e.code == 304:
                # Not modified. It confirms the rules in use only when it answers a version this engine asked about and,
                # where rules documents are signed, carries a signature of its own (over the nonce, the status and an
                # empty body).
                try:
                    e.close()
                except Exception:
                    pass
                if not etag:
                    self._cloud_fail("http", "unexpected 304")
                    raise RuntimeError("unexpected_304")
                sig304 = (e.headers.get("x-shield-resp-sig") if e.headers else None) or ""
                ok304 = False
                if sig304:
                    want = hmac.new(self._sec.encode(), f"resp\n{nonce}\n304\n{hashlib.sha256(b'').hexdigest()}".encode(), hashlib.sha256).hexdigest()
                    ok304 = hmac.compare_digest(str(sig304).encode("utf-8", "replace"), want.encode())
                    if not ok304:
                        self._cloud_fail("http", "bad response signature")
                        raise RuntimeError("bad_response_signature")
                self._cloud_ok()
                return None, ok304
            ra_raw = e.headers.get("Retry-After") if e.headers else None
            if e.code == 429 or (e.code == 503 and ra_raw):
                try:
                    ra = float(ra_raw)
                except (TypeError, ValueError):
                    ra = 30.0
                self._cloud_fail("rate_limited", max(1.0, min(300.0, ra if ra > 0 else 30.0)))
            elif e.code in (401, 403):
                self._cloud_fail("auth", e.code)
            elif e.code >= 500:
                self._cloud_fail("http", f"HTTP {e.code}")
            try:
                e.close()
            except Exception:
                pass
            raise
        except RuntimeError:
            raise
        except Exception as e:
            if not aux:
                self._cloud_fail("network", type(e).__name__)
            raise

    def _note_skew(self, hdrs) -> None:
        try:
            d = hdrs.get("Date") if hdrs else None
            if d:
                self._cloud["skew_s"] = round(time.time() - parsedate_to_datetime(d).timestamp())
        except Exception:
            pass

    def _expire_lists_if_stale(self) -> None:
        cl = self._cloud
        if self.lists_max_stale > 0 and cl["lists_ok"] and not cl["lists_expired"] and time.monotonic() - cl["lists_ok"] > self.lists_max_stale:
            # Never keep blocking on rules nobody could confirm or retract for this long: fall back to built-in rules.
            with self._lock:
                self._lists = _compile_lists({})
                self._etag = None
            cl["lists_expired"] = True
            self._log("warn", "lists_expired", f"No rule update for {round(self.lists_max_stale / 3600)}h: lists received from the cloud were dropped (built-in decoys, canaries and local quarantine remain active).")
            self._notify({"type": "lists_expired"})
            self._policy_drop()
        # A policy nobody confirmed for that long goes the same way, also while rule updates still arrive.
        p = self._pol
        if self.lists_max_stale > 0 and (p["rev"] is not None or p["ent"]) and time.monotonic() - p["ok_at"] > self.lists_max_stale:
            self._policy_drop()
            with self._lock:
                self._etag = None

    def _policy_drop(self) -> None:
        """Plan and policy are forgotten: every optional feature a policy configured is off, the built-in rules go on."""
        p = self._pol
        for name in p["enabled"]:
            try:
                _POLICY_SECTIONS[name]["clear"](self)
            except Exception:
                pass
        p.update(rev=None, seq=None, ent=None, applied=[], rejected={}, refresh=0.0, confirmable=False)

    def _policy_note(self, rejected: dict) -> None:
        p = self._pol
        for name, reason in rejected.items():
            if p["rejected"].get(name) == reason:
                continue
            self._notify({"type": "policy_rejected", "section": name, "reason": reason})
            self._log("info", "policy_rejected", f"A policy section from the rule server did not pass the local checks and was not applied ({name}: {reason}). The feature it configures stays off; everything else works as before.")
        p["rejected"] = rejected

    def _policy_accept(self, doc: dict, signed: bool) -> None:
        """Takes plan and policy from a rules document. Only a document whose response signature was verified can add,
        change or confirm them. An unsigned policy body may mean the server's policy changed, so it does not confirm
        the old one. A document without policy data, when unsigned lists are allowed, leaves it confirmable by 304."""
        p = self._pol
        if not p["on"]:
            return
        r = inspect_policy(doc, signed=signed, rev=p["rev"], enabled=p["enabled"])
        if r["state"] == "unsigned" or (r["state"] == "none" and not signed):
            p["confirmable"] = r["state"] == "none" and not self.require_signed_lists
            if r["state"] == "unsigned":
                self._log("info", "policy_unsigned", "The rule server sent plan or policy data in a response without a valid signature; it was ignored.")
            return
        rejected = dict(r["rejected"])
        ent = r["ent"]
        p["ent"] = ent
        p["refresh"] = float(ent["refresh_s"]) if ent and ent["refresh_s"] else 0.0
        if ent and ent["over"]:
            self._log("info", "plan_over", f"The workspace is over a limit of its plan ({', '.join(ent['over'])}). Protection is not affected.")
        if r["state"] == "rev_rollback":
            # An older policy than the one in force: not applied, and it does not confirm the one in force either.
            rejected["policy"] = r["state"]
            p["confirmable"] = False
            self._policy_note(rejected)
            return
        if r["state"] == "ok":
            p["rev"] = r["rev"]
        elif r["state"] not in ("none", "absent"):
            rejected["policy"] = r["state"]
        applied = []
        for name in p["enabled"]:
            handler = _POLICY_SECTIONS[name]
            try:
                if name in r["sections"]:
                    handler["apply"](self, r["sections"][name])
                    applied.append(name)
                else:
                    handler["clear"](self)
            except Exception:
                try:
                    handler["clear"](self)
                except Exception:
                    pass
                rejected[name] = "error"
        p["applied"] = applied
        p["ok_at"] = time.monotonic()
        p["confirmable"] = True
        if self._dlp_on and "dlp" not in applied and "dlp" not in rejected:
            self._log("info", "dlp_no_policy", f"REDME_SHIELD_DLP / dlp={self._dlp_cap} is set, but the policy of the workspace holds no response rules right now (its plan, or a setting in the console): responses are not looked at.")
        self._policy_note(rejected)

    def _policy_stats(self) -> dict:
        p = self._pol
        e = p["ent"]
        return {
            "enabled": p["on"],
            "caps": self._caps,
            "plan": e["plan"] if e else None,
            "features": list(e["features"]) if e else [],
            "limits": dict(e["limits"]) if e else {},
            "over": list(e["over"]) if e else [],
            "refresh_s": p["refresh"] or None,
            "rev": p["rev"],
            "sections": list(p["applied"]),
            "rejected": dict(p["rejected"]),
        }

    def _usage_host(self, host: str) -> None:
        u = self._use
        if len(host) > 261:
            return
        if len(u["seen"]) < 256:
            u["seen"].add(host)
        d = _registered_domain(host)
        if d:
            u["hosts"].add(d)

    def _usage_flush(self) -> bool:
        """One report per five minutes, only when there is something to say. Sent once: a report that fails is dropped,
        never retried or added to the next one, and a failure changes nothing else."""
        u = self._use
        if not u["on"]:
            return False
        now = int(time.time())
        u["next_at"] = time.monotonic() + _USAGE_EVERY_S
        total = self._c["requests"] - u["skipped"]
        # `dlp_local`: what the operator allows the response check to do here (off, detect or swap).
        doc: dict = {"inst": u["inst"], "from": u["from"], "to": now, "req": max(0, total - u["base"]), "hosts": len(u["hosts"]), "dlp_local": self._dlp_cap}
        u["from"], u["base"], u["hosts"], u["seen"] = now, total, set(), set()
        extra = False
        for name in self._pol["enabled"]:
            fn = _POLICY_SECTIONS[name].get("usage")
            try:
                part = fn(self) if fn else None
            except Exception:
                part = None
            if part:
                doc[name] = part
                extra = True
        doc["policy_rejected"] = [{"s": k, "r": v} for k, v in list(self._pol["rejected"].items())[:8]]
        if not (doc["req"] > 0 or extra or doc["policy_rejected"]) or not self._cloud_ready():
            return False
        try:
            self._call2("POST", "/v1/usage", json.dumps(doc, separators=(",", ":")).encode(), timeout=4.0, aux=True)
            u["sent"] += 1
            return True
        except Exception as e:
            # A rule server that does not know this call: ask again in six hours, not every five minutes.
            if getattr(e, "code", 0) in (404, 405, 501):
                u["next_at"] = time.monotonic() + 21600.0
            return False

    def refresh_now(self) -> bool:
        if not self.cloud_enabled:
            return False
        cl = self._cloud
        ok = False
        unconfirmed = False
        try:
            raw, signed = self._call2("GET", "/v1/lists", timeout=5.0, etag=self._etag, probe=time.monotonic() >= cl["paused_until"], mark_ok=False, caps=True)
            if raw is not None:
                if not signed and self.require_signed_lists:
                    raise RuntimeError("unsigned_lists_rejected")
                try:
                    doc = json.loads(raw)
                    if not isinstance(doc, dict):
                        raise ValueError("not an object")
                except ValueError:
                    self._cloud_fail("http", "invalid JSON in response")
                    raise
                self._cloud_ok()
                if signed:
                    cl["signed_at"] = time.monotonic()
                # A document older than the one in use is refused as a whole. `seq` rises with every document the rule
                # server builds; the mark is taken from signed documents only and is forgotten with the lists.
                seq = _policy_int(doc.get("seq"), 0, _POLICY_MAX_INT)
                if seq is not None and self._pol["seq"] is not None and seq < self._pol["seq"]:
                    raise RuntimeError("stale_lists_rejected")
                if seq is not None and signed:
                    self._pol["seq"] = seq
                # Tailored paths are taken from a signed document only, whatever `require_signed_lists` says.
                compiled = _compile_lists(doc, self._tailored_on and bool(signed))
                # The version comes back in a request header: anything that is not a short printable token is not kept.
                ver = doc.get("version")
                with self._lock:
                    self._lists = compiled
                    self._etag = ver if isinstance(ver, str) and _ETAG_RX.match(ver) else None
                cl["signed_lists"] = signed
                self._policy_accept(doc, signed)
                if compiled["rejected"]:
                    self._log("info", "rules_rejected", f"{compiled['rejected']} rule(s) from the cloud were not applied locally: {compiled['rejected_ranges']} address range(s) broader than /20 (IPv4) or /48 (IPv6) or covering private addresses, {compiled['rejected'] - compiled['rejected_ranges']} path or User-Agent rule(s) broad enough to match ordinary traffic. This is the engine's own safety limit; nothing needs to be done.")
                if self.cache_path:
                    # Keeping the lists for the next start is best effort: a folder that cannot be written does not
                    # make the update that was just applied a failed one.
                    try:
                        self._cache_store(doc, signed)
                    except Exception as e:
                        self._log("warn", "cache_write", f"The saved copy of the rules could not be written ({type(e).__name__}); rule updates are not affected.")
            else:
                # Not modified. Where rules documents are signed, an unsigned "not modified" confirms nothing: the rules
                # in use keep their age, and after an hour without a signed answer the whole document is asked for again.
                if self.require_signed_lists and not signed:
                    if time.monotonic() - cl["signed_at"] > cl["recheck_s"]:
                        with self._lock:
                            self._etag = None
                        cl["recheck_s"] = (45 + random.random() * 30) * 60
                    unconfirmed = True
                else:
                    if signed:
                        cl["signed_at"] = time.monotonic()
                    if signed or self._pol["confirmable"]:
                        self._pol["ok_at"] = time.monotonic()  # the policy in force is still the server's
            if not unconfirmed:
                cl["lists_ok"] = time.monotonic()
                if cl["lists_expired"]:
                    cl["lists_expired"] = False
                    self._warned.discard("lists_expired")
            self.last_refresh, self.last_error = time.time(), None
            ok = True
        except Exception as e:
            self._failed("lists", e)
            if "unsigned_lists_rejected" in str(e):
                self._log("warn", "unsigned_lists", "The rule server answered without a valid signature; the update was not applied and the rules in use stay in force. Rules documents must be signed unless REDME_SHIELD_REQUIRE_SIGNED_LISTS=0 (require_signed_lists=False) is set.")
            if "stale_lists_rejected" in str(e):
                self._log("info", "stale_lists", "The rule server answered with a rules document older than the one in use; it was not applied.")
        # Healthy: steady cadence. Failing: exponential backoff (capped at 5 min) with jitter; the next attempt is the probe.
        fails = cl["fails"]
        backoff = min(300.0, self.refresh * (2 ** min(fails, 6))) if fails > 0 else (self._pol["refresh"] or self.refresh)
        cl["next_refresh"] = time.monotonic() + backoff * ((0.75 + random.random() * 0.5) if fails > 0 else 1.0)
        return ok

    # ---- the saved copy of the rules --------------------------------------------------------------------------------
    # A file in a folder that others may reach is not a source of rules unless it proves where it came from: the
    # content carries a MAC made with the pairing secret, so an engine that is not paired never reads it, and neither
    # does one whose secret differs from the one that wrote it.

    def _cache_mac(self, payload: bytes) -> bytes:
        return hmac.new(self._sec.encode(), b"redme-shield lists cache\n" + payload, hashlib.sha256).hexdigest().encode("ascii")

    def _cache_store(self, doc: dict, signed: bool) -> None:
        """Writes the lists document for the next start. The file is made new each time (a temporary file with a random
        name in the same folder, created exclusively and without following a link, then renamed over the old one), so
        nothing a link points to is ever written to, and the old file is replaced as a whole or not at all. Plan and
        policy are never kept on disk: they count only with the signature they arrived with. Whether the document was
        signed is kept inside what the MAC covers."""
        path = self.cache_path
        kept = {k: v for k, v in doc.items() if k not in ("ent", "policy")} if ("ent" in doc or "policy" in doc) else doc
        payload = json.dumps({"signed": bool(signed), "at": int(time.time()), "doc": kept}, separators=(",", ":")).encode("utf-8")
        blob = _CACHE_MAGIC + self._cache_mac(payload) + b"\n" + payload
        tmp = os.path.join(os.path.dirname(path), f".{os.path.basename(path)}.{secrets.token_hex(8)}.part")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0), 0o600)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(blob)
            os.replace(tmp, path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def _cache_load(self) -> None:
        """Uses the saved lists of an earlier run: only when this engine is paired, the file is a regular file that
        group and others cannot write (and that is not a link), the MAC matches, and the age (taken from inside the
        MAC) is within `lists_max_stale`. With `require_signed_lists` on (the default), only a copy of a signed document counts. A
        file in any other form (the one older versions wrote included) is ignored. Never raises."""
        try:
            path = self.cache_path
            posix = os.name == "posix"
            st = os.lstat(path)
            if not stat.S_ISREG(st.st_mode) or (posix and st.st_mode & 0o022):
                return
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or (posix and st.st_mode & 0o022):
                    return
                with os.fdopen(fd, "rb") as fh:
                    fd = -1
                    data = fh.read(_MAX_RESP_BYTES + 1)
            finally:
                if fd >= 0:
                    os.close(fd)
            n = len(_CACHE_MAGIC)
            if len(data) > _MAX_RESP_BYTES or not data.startswith(_CACHE_MAGIC) or data[n + 64:n + 65] != b"\n":
                return
            payload = data[n + 65:]
            if not hmac.compare_digest(data[n:n + 64], self._cache_mac(payload)):
                return
            box = json.loads(payload)
            doc = box.get("doc") if isinstance(box, dict) else None
            at = box.get("at") if isinstance(box, dict) else None
            if not isinstance(doc, dict) or isinstance(at, bool) or not isinstance(at, (int, float)):
                return
            if self.require_signed_lists and box.get("signed") is not True:
                return
            age = time.time() - at
            # A cache older than the staleness limit is ignored: nobody could retract those rules meanwhile.
            if age < -86400 or (self.lists_max_stale and age > self.lists_max_stale):
                return
            self._lists = _compile_lists(doc, self._tailored_on and box.get("signed") is True)
            self._cloud["lists_ok"] = time.monotonic() - max(0.0, age)
        except Exception:
            pass

    def collect_runtime_sbom(self) -> dict[str, object]:
        """The same inventory as the module-level function."""
        return collect_runtime_sbom()

    def report_sbom_now(self) -> bool:
        if not self.cloud_enabled or not self._sbom_enabled:
            return False
        try:
            inventory = json.dumps(collect_runtime_sbom(), separators=(",", ":")).encode()
            self._call("POST", "/v1/sbom", inventory, timeout=6.0)
            self._sbom_sent_at = time.time()
            return True
        except Exception as e:
            self._failed("sbom", e)
            self._sbom_sent_at = time.time() - 43200 + 600  # retry in 10 minutes, not on every refresh
            return False

    def _refresh_loop(self) -> None:
        while True:
            try:
                self._expire_lists_if_stale()
                cl = self._cloud
                now = time.monotonic()
                if self._use["on"] and now >= self._use["next_at"]:
                    self._usage_flush()
                if now >= cl["next_refresh"] and now >= cl["paused_until"]:
                    self.refresh_now()
                    if self._sbom_enabled and cl["state"] == "ok" and (self._sbom_sent_at == 0.0 or time.time() - self._sbom_sent_at >= 43200):
                        self.report_sbom_now()
            except Exception:
                pass
            time.sleep(min(self.refresh, 10.0))

    def _event_loop(self) -> None:
        while True:
            ev = self._q.get()
            if not self._cloud_ready():
                self._c["dropped_events"] += 1
                continue
            try:
                self._call("POST", "/v1/events", json.dumps(ev).encode(), timeout=4.0)
            except Exception as e:
                self._failed("event", e)

    def _probe_loop(self) -> None:
        while True:
            time.sleep(3.0)
            if not self._cloud_ready():
                continue
            with self._lock:
                if not self._pending_probes:
                    continue
                items = [*self._pending_probes.values()][:100]
                self._pending_probes.clear()
            try:
                self._call("POST", "/v1/probes", json.dumps({"items": items}).encode(), timeout=4.0)
            except Exception as e:
                self._failed("probes", e)




_REASONS = {200: "OK", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found", 429: "Too Many Requests", 503: "Service Unavailable"}


def _on_asyncio() -> bool:
    """True when the caller runs on an asyncio event loop (a slow download is written with its timers only)."""
    try:
        import asyncio
        asyncio.get_running_loop()
        return True
    except Exception:
        return False


def _decoy_held(method: str, headers: dict, extra) -> bool:
    """True when a GET or HEAD request for a decoy says it already holds this very file: its If-None-Match names the
    validator (in a list, or as a weak one, or `*`), or, without If-None-Match, its If-Modified-Since is the date of
    the file as it was sent. A static file server answers such a request with 304."""
    etag = next((v for k, v in extra if k == "ETag"), None)
    if not etag or method not in ("GET", "HEAD"):
        return False
    inm = headers.get("if-none-match")
    if inm:
        if len(inm) > 1024:
            return False
        for part in inm.split(",", 16)[:16]:
            v = part.strip()
            if v == "*":
                return True
            if v.startswith("W/"):
                v = v[2:]
            if v == etag:
                return True
        return False
    ims = headers.get("if-modified-since")
    return bool(ims) and ims.strip() == next((v for k, v in extra if k == "Last-Modified"), None)


class ShieldMiddleware:
    """1-line ASGI middleware for FastAPI, Starlette, Litestar, or Quart.

    An `is_protected` hook receives the ASGI `scope` of the request."""

    def __init__(self, app, shield: Shield | None = None):
        self.app = app
        self.shield = Shield.from_env() if shield is None else shield

    async def __call__(self, scope, receive, send):
        sh = self.shield
        typ = scope.get("type")
        if typ != "http" or sh.disabled:
            if typ == "websocket" and not sh.disabled:
                return await self._websocket(scope, receive, send)
            return await self.app(scope, receive, send)
        method = "GET"
        path = "/"
        query = ""
        host = ""
        client_ip = ""
        headers: dict = {}
        pre = (None, None)
        decision = None
        watch = None
        # Only the decision is inside the fail-open `try`. Once the engine has decided to answer a request itself,
        # the application is not called for it, also when sending that answer fails.
        try:
            for hk, hv in (scope.get("headers") or []):
                name = hk.decode("latin1").lower()
                val = hv.decode("latin1")
                # Several lines with the same name are one comma-separated list (as Node.js, Go and WSGI see them).
                headers[name] = f"{headers[name]}, {val}" if name in headers else val
            peer_ip = (scope.get("client") or ("", 0))[0]
            pre = sh._resolve(peer_ip, headers)
            client_ip = str(pre[0]) if pre[0] is not None else ""
            method = scope.get("method", "GET")
            path = scope.get("path", "/")
            query = (scope.get("query_string") or b"").decode("latin1")
            host = headers.get("host", "")
            watch = [] if sh._lists["tailored"]["watch"] else None
            decision = sh.decide_request(method, path, query, host, None, headers, req=scope, _lower=True, _pre=pre,
                                         _stream=sh._maze is not None and _on_asyncio(), _watch=watch)
        except Exception:
            decision = None
        if decision is not None:
            try:
                code, ct, body = decision
                extra = getattr(decision, "headers", None) or []
                out = [(k.lower().encode("latin1"), v.encode("latin1")) for k, v in extra]
                if getattr(decision, "drip", None) is not None:
                    return await self._maze_drip(decision, out, method, receive, send)
                if code == 200 and _decoy_held(method, headers, extra):
                    await send({"type": "http.response.start", "status": 304, "headers": out})
                    await send({"type": "http.response.body", "body": b""})
                    return
                out += [(b"content-type", ct.encode("latin1")), (b"content-length", str(len(body)).encode("latin1"))]
                await send({"type": "http.response.start", "status": code, "headers": out})
                await send({"type": "http.response.body", "body": b"" if method == "HEAD" else body})
            except Exception:
                pass  # the connection is gone; the request stays answered by the engine
            return
        eng = None
        try:
            eng = sh._dlp_begin(method, path, headers) if sh._dlp is not None else None
        except Exception:
            eng = None
        if eng is None and not sh.cloud_enabled and sh._burst == "off":
            return await self.app(scope, receive, send)
        status_holder = [200]
        if eng is None:
            async def _send_wrap(msg):
                if msg.get("type") == "http.response.start":
                    status_holder[0] = int(msg.get("status", 200))
                await send(msg)

            await self.app(scope, receive, _send_wrap)
        else:
            await self._dlp_run(eng, scope, receive, send, status_holder, client_ip, path)
        if status_holder[0] == 404 or status_holder[0] == 401:
            try:
                sh._note_status(status_holder[0], pre[0], pre[1], path, sh._burst == "quarantine" and _sent_by_browser(headers))
            except Exception:
                pass
        # A watched path is reported under the name the rule server gave it, and only so.
        watched = bool(watch) and sh._path_words
        if watched:
            try:
                sh._record_watch(watch, method, status_holder[0], client_ip, headers)
            except Exception:
                pass
        if status_holder[0] == 404 and sh.cloud_enabled and not watched:
            try:
                sh._record_probe("recon_404", method, host, path, query, 404, client_ip, headers.get("user-agent", ""), _header_shape(headers))
            except Exception:
                pass


    async def _websocket(self, scope, receive, send):
        """A WebSocket connection gets the address rules: the same decision as for an http request with its path,
        headers and client. A refusal is answered here, by closing the handshake (code 1008) without the application
        seeing the connection. A decoy, or anything else that is not a refusal, passes to the application untouched,
        and so does every connection for which the decision fails: this never raises into the application."""
        sh = self.shield
        refuse = False
        try:
            headers: dict = {}
            for hk, hv in (scope.get("headers") or []):
                name = hk.decode("latin1").lower()
                val = hv.decode("latin1")
                headers[name] = f"{headers[name]}, {val}" if name in headers else val
            pre = sh._resolve((scope.get("client") or ("", 0))[0], headers)
            decision = sh.decide_request("GET", scope.get("path", "/"), (scope.get("query_string") or b"").decode("latin1"),
                                         headers.get("host", ""), None, headers, req=scope, _lower=True, _pre=pre)
            # A refusal is the engine's refusal (status 400-599); a decoy or a follow-up page is a 200 answer.
            refuse = decision is not None and (decision is sh._forbidden or int(decision[0]) >= 400)
        except Exception:
            refuse = False
        if not refuse:
            return await self.app(scope, receive, send)
        try:
            msg = await receive()  # the server's `websocket.connect`
            if msg.get("type") != "websocket.disconnect":
                await send({"type": "websocket.close", "code": 1008})
        except Exception:
            pass  # the connection is gone

    async def _maze_drip(self, decision, out, method, receive, send):
        """A slow download: one piece a second from the event loop, so nothing waits in a thread and no worker is
        held. It ends the moment the client is gone, and is given up shortly after the time limit whatever the client
        does (a client that does not read makes `send` wait; that wait has the same limit)."""
        import asyncio
        sh = self.shield
        N = sh._mz
        d = decision.drip
        watch = None
        try:
            loop = asyncio.get_running_loop()
            end_at = loop.time() + d["ms"] / 1000.0 + 2.0
            await asyncio.wait_for(send({"type": "http.response.start", "status": decision[0], "headers": out + [(b"content-type", decision[1].encode("latin1"))]}), d["ms"] / 1000.0 + 2.0)
            if method == "HEAD" or d["total"] <= 0:
                await send({"type": "http.response.body", "body": b""})
                return

            async def gone():
                while True:
                    msg = await receive()
                    if msg.get("type") == "http.disconnect":
                        return

            watch = asyncio.ensure_future(gone())
            rng = _MazeRng(d["seed"])
            sent = 0
            while sent < d["total"]:
                piece = rng.take(min(d["bps"], d["total"] - sent))
                sent += len(piece)
                await asyncio.wait_for(send({"type": "http.response.body", "body": piece, "more_body": True}), max(0.05, end_at - loop.time()))
                N["bytes"] += len(piece)
                N["win"]["bytes"] += len(piece)
                if sent >= d["total"]:
                    break
                done, _pending = await asyncio.wait({watch}, timeout=1.0)
                if done or loop.time() >= end_at:
                    return
            await asyncio.wait_for(send({"type": "http.response.body", "body": b"", "more_body": False}), max(0.05, end_at - loop.time()))
        except Exception:
            pass  # the connection is gone, or the time is up
        finally:
            if d.get("held"):
                d["held"] = False
                with sh._lock:
                    N["active"] -= 1
            if watch is not None:
                watch.cancel()

    async def _dlp_run(self, eng, scope, receive, send, status_holder, client_ip, path):
        """Runs the application with the response check between it and the server. Whether the response is looked at
        is decided when its status and headers arrive. Everything here fails open: whatever goes wrong, the
        application's messages are passed on as they are.

        The start message of a response that has a Content-Length waits for the first body message (which follows at
        once), so that `Cache-Control: private, no-store` can be set, and a validator of the old bytes (ETag,
        Content-MD5, a digest header) taken off, when a value in it is replaced. A streamed
        response is never made to wait. An unfinished candidate at the end of a piece is passed on as it is when no
        next piece comes within 100 ms (asyncio only; on another event loop it waits for the next piece)."""
        sh = self.shield
        state = {"st": None, "start": None, "timer": None, "lock": None, "closed": False}

        def cancel_timer():
            t = state["timer"]
            if t is not None:
                state["timer"] = None
                try:
                    t.cancel()
                except Exception:
                    pass

        async def flush_start(changed=False):
            msg = state["start"]
            if msg is None:
                return
            state["start"] = None
            if changed:
                # A value in the body was replaced: a validator the application made from the old bytes does not go
                # out with the new ones, and (unless dlp_no_store is off) the response is not to be stored.
                try:
                    drop = _DLP_VALIDATORS | {"cache-control"} if sh._dlp_no_store else _DLP_VALIDATORS
                    hs = [h for h in (msg.get("headers") or []) if bytes(h[0]).decode("latin1").lower() not in drop]
                    if sh._dlp_no_store:
                        hs.append((b"cache-control", b"private, no-store"))
                    msg = dict(msg)
                    msg["headers"] = hs
                except Exception:
                    pass
            await send(msg)

        async def late():
            # The next piece did not come in time: what waits goes out as it is.
            try:
                async with state["lock"]:
                    st = state["st"]
                    if state["closed"] or not st or st.done:
                        return
                    c = eng.release(st)
                    sh._dlp_after(st, path, status_holder[0])   # it was looked at as if the response ended here
                    if c:
                        sh._dlp_n["partial"] += 1
                        await send({"type": "http.response.body", "body": c, "more_body": True})
            except Exception:
                pass

        def arm_timer():
            try:
                import asyncio
                loop = asyncio.get_running_loop()
                if state["lock"] is None:
                    state["lock"] = asyncio.Lock()
                state["timer"] = loop.call_later(_DLP_HOLD_S, lambda: loop.create_task(late()))
            except Exception:
                state["timer"] = None

        async def _send_wrap(msg):
            typ = msg.get("type")
            if typ == "http.response.start":
                status_holder[0] = int(msg.get("status", 200))
                try:
                    hs = {}
                    for hk, hv in (msg.get("headers") or []):
                        hs[bytes(hk).decode("latin1").lower()] = bytes(hv).decode("latin1").lower()
                    if state["st"] is None and _dlp_target(eng, status_holder[0], lambda name: hs.get(name, ""), path):
                        state["st"] = sh._dlp_start(eng, client_ip)
                        if eng.swap and "content-length" in hs:
                            state["start"] = msg
                            return
                    elif state["st"] is None:
                        state["st"] = False
                except Exception:
                    state["st"] = False
                await send(msg)
                return
            st = state["st"]
            if typ != "http.response.body" or not st:
                if state["start"] is not None:
                    await flush_start()
                await send(msg)
                return
            cancel_timer()
            lock = state["lock"]
            if lock is not None:
                await lock.acquire()
            try:
                more = bool(msg.get("more_body", False))
                out = None
                if not st.done:
                    try:
                        body = msg.get("body", b"")
                        if not isinstance(body, bytes):
                            body = bytes(body)
                        out = eng.feed(st, body, not more)
                        sh._dlp_after(st, path, status_holder[0])
                    except Exception:
                        out = None
                if state["start"] is not None:
                    await flush_start(st.changed)
                if out is not None and out is not msg.get("body"):
                    msg = dict(msg)
                    msg["body"] = out
                if not more:
                    state["closed"] = True
                await send(msg)
                if more and st.carry:
                    arm_timer()
            finally:
                if lock is not None:
                    lock.release()

        try:
            await self.app(scope, receive, _send_wrap)
        finally:
            state["closed"] = True
            cancel_timer()
        if state["start"] is not None:
            await flush_start()


class ShieldWSGIMiddleware:
    """1-line WSGI middleware for Flask, Django WSGI, Gunicorn, or uWSGI.

    An `is_protected` hook receives the WSGI `environ` of the request."""

    def __init__(self, app, shield: Shield | None = None):
        self.app = app
        self.shield = Shield.from_env() if shield is None else shield

    def __call__(self, environ, start_response):
        sh = self.shield
        if sh.disabled:
            return self.app(environ, start_response)
        method = "GET"
        path = "/"
        query = ""
        host = ""
        client_ip = ""
        headers = {}
        pre = (None, None)
        decision = None
        watch = None
        # Only the decision is inside the fail-open `try`. Once the engine has decided to answer a request itself,
        # the application is not called for it: an error while the answer is handed to the server goes to the server.
        try:
            method = environ.get("REQUEST_METHOD", "GET")
            path = environ.get("PATH_INFO", "/") or "/"
            query = environ.get("QUERY_STRING", "") or ""
            host = environ.get("HTTP_HOST") or environ.get("SERVER_NAME", "")
            for k, v in environ.items():
                if k.startswith("HTTP_"):
                    headers[k[5:].replace("_", "-").lower()] = str(v)
            pre = sh._resolve(environ.get("REMOTE_ADDR", "") or "", headers)
            # The address every decision for this request uses; what is reported about the request names the same one.
            client_ip = str(pre[0]) if pre[0] is not None else ""
            watch = [] if sh._lists["tailored"]["watch"] else None
            decision = sh.decide_request(method, path, query, host, None, headers, req=environ, _lower=True, _pre=pre, _watch=watch)
        except Exception:
            decision = None
        if decision is not None:
            code, ct, body = decision
            extra = list(getattr(decision, "headers", None) or [])
            if code == 200 and _decoy_held(method, headers, extra):
                start_response("304 Not Modified", extra)
                return [b""]
            start_response(f"{code} {_REASONS.get(code, 'Error')}", extra + [("Content-Type", ct), ("Content-Length", str(len(body)))])
            return [b"" if method == "HEAD" else body]
        eng = None
        try:
            eng = sh._dlp_begin(method, path, headers) if sh._dlp is not None else None
        except Exception:
            eng = None
        if eng is None and not sh.cloud_enabled and sh._burst == "off":
            return self.app(environ, start_response)
        status_holder = [200]
        # Response check: `st` is None until the application has given status and headers, then a state or False.
        # The call to the server's start_response waits for the first piece of a response that has a Content-Length,
        # so that `Cache-Control: private, no-store` can be set, and a validator of the old bytes (ETag, Content-MD5,
        # a digest header) taken off, when a value in it is replaced.
        d = {"st": None, "pending": None, "write": None} if eng is not None else None

        def _dlp_flush(changed=False):
            pend = d["pending"]
            if pend is None:
                return
            d["pending"] = None
            status, hs, exc_info = pend
            if changed:
                # A value in the body was replaced: a validator the application made from the old bytes does not go
                # out with the new ones, and (unless dlp_no_store is off) the response is not to be stored.
                drop = _DLP_VALIDATORS | {"cache-control"} if sh._dlp_no_store else _DLP_VALIDATORS
                hs = [h for h in hs if str(h[0]).lower() not in drop]
                if sh._dlp_no_store:
                    hs.append(("Cache-Control", "private, no-store"))
            d["write"] = start_response(status, hs, exc_info) if exc_info else start_response(status, hs)

        def _dlp_write(data):
            # The legacy write() callable: what goes through it is not looked at, and neither is the rest.
            _dlp_flush()
            if d["st"]:
                d["st"].done = True
            return d["write"](data)

        def _sr_wrap(status, response_headers, exc_info=None):
            try:
                status_holder[0] = int(str(status).split(" ", 1)[0])
            except Exception:
                pass
            if d is not None:
                try:
                    hs = {str(k).lower(): str(v).lower() for k, v in response_headers}
                    d["pending"] = None
                    if _dlp_target(eng, status_holder[0], lambda name: hs.get(name, ""), path):
                        if not d["st"]:
                            d["st"] = sh._dlp_start(eng, client_ip)
                        if eng.swap and "content-length" in hs:
                            d["pending"] = (status, list(response_headers), exc_info)
                            return _dlp_write
                    else:
                        d["st"] = False
                except Exception:
                    d["st"] = False
                    d["pending"] = None
            return start_response(status, response_headers, exc_info)

        resp = self.app(environ, _sr_wrap)
        if d is not None:
            try:
                wrapper = environ.get("wsgi.file_wrapper")
                if wrapper is not None and isinstance(wrapper, type) and isinstance(resp, wrapper):
                    _dlp_flush()            # a file handed to the server to send: not looked at
                elif isinstance(resp, (list, tuple)) and d["st"]:
                    resp = _dlp_whole(sh, eng, d, _dlp_flush, resp, path, status_holder)
                elif not isinstance(resp, (list, tuple)):
                    resp = _DlpIter(sh, eng, d, _dlp_flush, resp, path, status_holder)
                else:
                    _dlp_flush()
            except Exception:
                _dlp_flush()
        if status_holder[0] == 404 or status_holder[0] == 401:
            try:
                sh._note_status(status_holder[0], pre[0], pre[1], path, sh._burst == "quarantine" and _sent_by_browser(headers))
            except Exception:
                pass
        # A watched path is reported under the name the rule server gave it, and only so.
        watched = bool(watch) and sh._path_words
        if watched:
            try:
                sh._record_watch(watch, method, status_holder[0], client_ip, headers)
            except Exception:
                pass
        if status_holder[0] == 404 and sh.cloud_enabled and not watched:
            try:
                sh._record_probe("recon_404", method, host, path, query, 404, client_ip, headers.get("user-agent", ""), _header_shape(headers))
            except Exception:
                pass
        return resp


def _dlp_whole(sh, eng, d, flush, resp, path, status_holder):
    """A response the application returned as a list: looked at here and now, and returned as a list of the same length."""
    st = d["st"]
    out = []
    last = len(resp) - 1
    for i, piece in enumerate(resp):
        out.append(eng.feed(st, piece, i == last) if isinstance(piece, bytes) and not st.done else piece)
    if st.carry:  # a piece the check could not read came last
        out.append(eng.release(st))
    sh._dlp_after(st, path, status_holder[0])
    flush(st.changed)
    return out


class _DlpIter:
    """The response of a WSGI application, piece by piece, with the response check in between. `close()` is passed on.
    An unfinished candidate at the end of a piece waits for the next piece or the end (a WSGI server asks for
    pieces; nothing can be sent in between)."""

    def __init__(self, sh, eng, d, flush, resp, path, status_holder):
        self._sh, self._eng, self._d, self._flush, self._resp, self._path, self._status = sh, eng, d, flush, resp, path, status_holder
        self._it = None
        self._ended = False

    def __iter__(self):
        return self

    def __next__(self):
        if self._ended:
            raise StopIteration
        if self._it is None:
            self._it = iter(self._resp)
        d = self._d
        try:
            piece = next(self._it)
        except StopIteration:
            self._ended = True
            st = d["st"]
            tail = b""
            if st and not st.done:
                try:
                    tail = self._eng.feed(st, b"", True)
                    self._sh._dlp_after(st, self._path, self._status[0])
                except Exception:
                    tail = b""
            self._flush(bool(st) and st.changed)
            if tail:
                return tail
            raise
        st = d["st"]
        if st and not st.done and isinstance(piece, bytes):
            try:
                piece = self._eng.feed(st, piece, False)
                self._sh._dlp_after(st, self._path, self._status[0])
            except Exception:
                pass
        if d["pending"] is not None:
            self._flush(bool(st) and st.changed)
        return piece

    def close(self):
        try:
            self._flush()
        finally:
            close = getattr(self._resp, "close", None)
            if close is not None:
                close()


# ---- command line support: .env, the pairing server address, text that came from the network ------------------------
# `python3 redmeshield.py init` (a copied single file) and the `redme_shield` command line (pip) share what follows, so
# that both treat .env, the server address and the server's answers the same way. Nothing here runs on a request.

_ENV_KEY_RX = re.compile(rb"^[ \t]*([A-Z0-9_]+)[ \t]*=")
_ENV_SEED_RX = re.compile(rb"^[ \t]*(?:export[ \t]+)?REDME_SHIELD_SEED[ \t]*=[ \t]*[^ \t\r\n]", re.M)
_PAIRING_KEY_ID_RX = re.compile(r"[A-Za-z0-9_-]{4,128}")
_PAIRING_SECRET_RX = re.compile(r"[A-Za-z0-9_-]{16,256}")
_SYMLINK_NOTE = ".env is a symbolic link and was left untouched. Set the values in the file it points to."
_WRITE_FAILED = "Could not write .env; the new key was not stored. Create a key in the console and set it yourself."


def _cli_printable(v, limit: int = 300) -> str:
    """Text that came from the network (or from a file) is printed without control characters."""
    return re.sub(r"[^\x20-\x7e]", "", str("" if v is None else v))[:limit]


def _cli_sanitize_slug(raw) -> str:
    s = str(raw or "web-app").lower()
    s = re.sub(r"^@[^/]+/", "", s)
    s = re.sub(r"[^a-z0-9-]+", "-", s)
    s = re.sub(r"^-+|-+$", "", s)[:38]
    return s if re.match(r"^[a-z0-9][a-z0-9-]{1,38}$", s) and not s.startswith("e2e") else "web-app"


def _cli_check_base_url(raw) -> str:
    """The pairing server: https, or http on this machine only (used by tests). Returns the origin."""
    import urllib.parse
    try:
        u = urllib.parse.urlsplit(str(raw))
        host = (u.hostname or "").lower()
        port = u.port
    except ValueError:
        raise ValueError("The server URL is not a URL.") from None
    if u.scheme not in ("http", "https") or not host:
        raise ValueError("The server URL is not a URL." if not host or not u.scheme else "The server URL must start with https:// (http:// is accepted for localhost only).")
    if u.scheme != "https" and host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("The server URL must start with https:// (http:// is accepted for localhost only).")
    if u.username or u.password:
        raise ValueError("The server URL must not contain credentials.")
    if port is not None and port == (443 if u.scheme == "https" else 80):
        port = None
    shown = f"[{host}]" if ":" in host else host
    return f"{u.scheme}://{shown}" + (f":{port}" if port is not None else "")


def _cli_same_origin_address(raw, base: str) -> str:
    """The approval address the server sent, when it is plain printable text on the same origin as the pairing server
    ('' otherwise): only such an address is opened in the browser, any other is shown and left to the person."""
    if not isinstance(raw, str) or len(raw) > 2048 or not re.fullmatch(r"[\x21-\x7e]+", raw):
        return ""
    try:
        return raw if _cli_check_base_url(raw) == _cli_check_base_url(base) else ""
    except ValueError:
        return ""


def _cli_valid_paired_key(key_id, secret) -> bool:
    """What the server may hand out as a key: letters, digits, `_` and `-` within a sensible length."""
    return (isinstance(key_id, str) and isinstance(secret, str)
            and bool(_PAIRING_KEY_ID_RX.fullmatch(key_id)) and bool(_PAIRING_SECRET_RX.fullmatch(secret)))


def _cli_seconds(v, dflt: float, cap: float = 1800.0) -> float:
    """Seconds from a server answer: a number in (0, cap], else the default."""
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        try:
            v = float(v) if isinstance(v, str) and v.strip() else None
        except ValueError:
            v = None
    if v is None or v != v or v in (float("inf"), float("-inf")) or v <= 0:
        return dflt
    return min(float(v), cap)


def _cli_clean_env_val(v) -> str:
    return re.sub(r'[\r\n\0"$\\`]', "", str("" if v is None else v)).strip()


def _cli_read_regular(path: str, follow: bool = False, limit: int = 0):
    """Reads a regular file through one descriptor, so that what was looked at is what is read. Returns (bytes, stat).
    A pipe or a device is refused without waiting for it. A link is refused unless `follow` is set; where the system
    cannot say so at open time, the file that was opened must be the one that was looked at first. With `limit` above 0
    a larger file is refused, however it grew after it was looked at. Raises OSError."""
    name = os.path.basename(path)
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    lst = None
    if not follow:
        flags |= getattr(os, "O_NOFOLLOW", 0)
        lst = os.lstat(path)
        if not stat.S_ISREG(lst.st_mode):
            raise OSError(f"{name} is not a regular file")
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or (lst is not None and not os.path.samestat(lst, st)):
            raise OSError(f"{name} is not a regular file")
        if limit and st.st_size > limit:
            raise OSError(f"{name} is larger than {limit} bytes")
        with os.fdopen(fd, "rb") as f:
            fd = -1
            data = f.read(limit + 1) if limit else f.read()
    finally:
        if fd >= 0:
            os.close(fd)
    if limit and len(data) > limit:
        raise OSError(f"{name} is larger than {limit} bytes")
    return data, st


def _env_ignored(env_path: str) -> bool:
    """True when a .gitignore next to .env lists it (plain `.env`, `/.env`, `.env*` or `*.env`)."""
    try:
        raw, _ = _cli_read_regular(os.path.join(os.path.dirname(os.path.abspath(env_path)), ".gitignore"), True)
        rows = [ln.strip() for ln in raw.decode("utf-8").splitlines()]
        return any(r in (".env", "/.env", ".env*", "/.env*", "*.env", ".env.*") for r in rows)
    except (OSError, UnicodeDecodeError):
        return False


def _env_open_note(env_path: str) -> str:
    """A warning when .env can be read by group or others ('' otherwise). The mode itself is never changed."""
    try:
        mode = os.stat(env_path).st_mode & 0o777
    except OSError:
        return ""
    if mode & 0o044 and os.name != "nt":
        return f".env can be read by other users on this machine (mode {mode:o}); its mode was left as it was. Consider chmod 600 .env."
    return ""


def _cli_replace_file(dest: str, data: bytes, new_mode: int = 0o600) -> None:
    """Replaces a regular file (or creates it) with `data`, never writing through a link. The content goes to a
    temporary file in the same folder and is renamed over the old one, so a failure half-way cannot lose what the file
    held. A new file gets `new_mode`; an existing one keeps its mode and its owner and group (copied from the old
    file; a user who may not hand the file to its owner rewrites it in place instead). Where a rename is not possible
    (a single file mounted into a container) or the folder cannot be written by this user, the file is rewritten in
    place: it is not cut first, the new content is written over the old one and a failure puts the old bytes back.
    When the temporary file cannot be written for any other reason (no space left, a quota, an I/O error) the existing
    file is left exactly as it was and the error is raised."""
    import errno
    import stat
    try:
        st = os.lstat(dest)
    except OSError:
        st = None
    if st is not None and not stat.S_ISREG(st.st_mode):
        raise OSError(f"{os.path.basename(dest)} is not a regular file")
    binary = getattr(os, "O_BINARY", 0)
    tmp = f"{dest}.tmp.{os.getpid()}.{os.urandom(4).hex()}"
    fd = None
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | binary, new_mode)
    except OSError as e:
        # Only a folder this user may not write to (or a read-only one) is a reason to rewrite the file in place.
        if st is None or e.errno not in (errno.EACCES, errno.EPERM, errno.EROFS):
            raise
    renamed = False
    if fd is not None:
        try:
            kept = True
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                try:
                    os.fsync(f.fileno())
                except OSError:
                    pass
                # Everything done to the temporary file is done through the descriptor it was created with: a name that
                # was given to something else in the meantime (a link to another file) is not followed.
                if st is not None:
                    if hasattr(os, "fchown"):
                        try:
                            os.fchown(f.fileno(), st.st_uid, st.st_gid)
                        except OSError:
                            try:
                                os.fchown(f.fileno(), -1, st.st_gid)
                            except OSError:
                                pass
                    try:
                        if hasattr(os, "fchmod"):
                            os.fchmod(f.fileno(), stat.S_IMODE(st.st_mode) & 0o777)
                        else:
                            os.chmod(tmp, stat.S_IMODE(st.st_mode) & 0o777)
                    except OSError:
                        pass
                made = os.fstat(f.fileno())
            if not os.path.samestat(os.lstat(tmp), made):
                raise OSError(f"the temporary file for {os.path.basename(dest)} was replaced while it was written")
            if st is not None:
                kept = made.st_uid == st.st_uid and made.st_gid == st.st_gid and st.st_nlink <= 1
                if not kept and not os.access(dest, os.W_OK):
                    kept = True  # not writable in place: replace it
            if kept:
                try:
                    os.replace(tmp, dest)
                    renamed = True
                except OSError:
                    if st is None:
                        raise
        finally:
            try:
                os.unlink(tmp)
            except OSError:
                pass
    if renamed:
        return
    _cli_rewrite_in_place(dest, data, st)


def _cli_rewrite_in_place(dest: str, data: bytes, looked_at=None) -> None:
    """Writes `data` over an existing file without cutting it first: the bytes from the first one that differs are
    written, the length is then set, and a failure puts the old bytes back. The file is opened once, without following
    a link, and what is read and what is written is that one file: a regular file, and the one that was looked at
    first (`looked_at`, a stat result) when the caller says which."""
    import errno
    binary = getattr(os, "O_BINARY", 0)
    fd = os.open(dest, os.O_RDWR | binary | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    try:
        got = os.fstat(fd)
        if not stat.S_ISREG(got.st_mode) or (looked_at is not None and not os.path.samestat(looked_at, got)):
            raise OSError(f"{os.path.basename(dest)} is not the regular file that was looked at")
        parts = []
        while True:
            piece = os.read(fd, 1 << 20)
            if not piece:
                break
            parts.append(piece)
        orig = b"".join(parts)
        same = 0
        for same in range(min(len(orig), len(data)) + 1):
            if same == len(orig) or same == len(data) or orig[same] != data[same]:
                break

        def put(buf: bytes) -> None:
            os.lseek(fd, same, 0)
            view = memoryview(buf)[same:]
            while view:
                view = view[os.write(fd, view):]

        try:
            put(data)
            if len(data) < len(orig):
                os.ftruncate(fd, len(data))
            try:
                os.fsync(fd)
            except OSError as e:
                if e.errno not in (errno.EINVAL, getattr(errno, "ENOTSUP", errno.EINVAL)):
                    raise
        except OSError:
            try:
                put(orig)
            except OSError:
                pass  # the old bytes could not be put back either
            try:
                os.ftruncate(fd, len(orig))
            except OSError:
                pass
            raise
    finally:
        os.close(fd)


def _cli_check_env_writable(env_path: str):
    """Whether .env can be updated here, asked before anything is issued: ('ok', ''), ('symlink', '') or ('refused', why)."""
    import stat
    try:
        st = os.lstat(env_path)
    except FileNotFoundError:
        st = None
    except OSError:
        return "refused", "cannot be read"
    if st is not None and stat.S_ISLNK(st.st_mode):
        return "symlink", ""
    if st is not None and not stat.S_ISREG(st.st_mode):
        return "refused", "not a regular file"
    if st is not None and not os.access(env_path, os.R_OK):
        return "refused", "cannot be read"
    probe = f"{env_path}.tmp.{os.getpid()}.{os.urandom(4).hex()}"
    made = False
    try:
        os.close(os.open(probe, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        made = True
    except OSError:
        made = False
    finally:
        try:
            os.unlink(probe)
        except OSError:
            pass
    if made or (st is not None and os.access(env_path, os.W_OK)):
        return "ok", ""
    return "refused", "cannot be written"


def _cli_upsert_env_bytes(data, kv: dict) -> bytes:
    """The new content of .env, as bytes. The file is handled byte by byte: a line this tool does not set is kept exactly
    as it was, in whatever encoding it has. Lines that set one of the keys are replaced, the other keys are appended
    under a `# Redme Shield` comment, line ends become \\n and the file ends with one. `data` is None when there is no
    .env yet."""
    lines = re.split(rb"\r?\n", data) if data is not None else []
    remaining = dict(kv)
    updated = []
    for ln in lines:
        m = _ENV_KEY_RX.match(ln)
        if m and m.group(1).decode("ascii") in remaining:
            key = m.group(1).decode("ascii")
            updated.append(f'{key}="{_cli_clean_env_val(remaining.pop(key))}"'.encode("utf-8"))
        else:
            updated.append(ln)
    if remaining:
        if updated and not re.fullmatch(rb"[ \t\r\f\v]*", updated[-1]):
            updated.append(b"")
        updated.append(b"# Redme Shield")
        for k, v in remaining.items():
            if re.match(r"^[A-Z0-9_]+$", k):
                updated.append(f'{k}="{_cli_clean_env_val(v)}"'.encode("utf-8"))
    return re.sub(rb"\n*$", b"\n", b"\n".join(updated), count=1)


def _cli_upsert_env_file(env_path: str, kv: dict):
    """Writes keys into .env. Returns (state, notes): 'written' (a new file gets mode 0600; an existing one keeps its
    mode, owner and group, and a note says when others can read it) or 'symlink' (left untouched). A write error is
    raised. .gitignore is never edited."""
    import stat
    notes: list = []
    try:
        st = os.lstat(env_path)
    except OSError:
        st = None
    if st is not None and stat.S_ISLNK(st.st_mode):
        return "symlink", notes
    data = None
    mode = 0o600
    if st is not None:
        # One descriptor, opened without following a link: what was looked at is what is read, and its mode is the
        # mode that is kept.
        data, got = _cli_read_regular(env_path)
        mode = stat.S_IMODE(got.st_mode) & 0o777
    _cli_replace_file(env_path, _cli_upsert_env_bytes(data, kv), 0o600)
    if st is not None and (mode & 0o044) and os.name != "nt":
        notes.append(f".env can be read by other users on this machine (mode {mode:o}); its mode was left as it was. Consider chmod 600 .env.")
    if not _env_ignored(env_path):
        notes.append(".env is not listed in .gitignore here. Add it before you commit (this tool does not edit .gitignore).")
    return "written", notes


def _ensure_seed(env_path: str, notes=None) -> str:
    """Writes REDME_SHIELD_SEED to .env once. The value is never printed. A new .env gets mode 0600; an existing one keeps
    its mode and owner. A symbolic link is left alone ("symlink"): the caller tells the operator to set the seed where
    that link points. Returns environment | present | created | symlink | failed."""
    try:
        if os.environ.get("REDME_SHIELD_SEED"):
            return "environment"
        if os.path.exists(env_path):
            # (A link is read here: this only asks whether a seed is set; a pipe is refused without waiting for it.)
            if _ENV_SEED_RX.search(_cli_read_regular(env_path, True)[0]):
                return "present"
        state, got = _cli_upsert_env_file(env_path, {"REDME_SHIELD_SEED": secrets.token_hex(32)})
        if state == "symlink":
            return "symlink"
        if notes is not None:
            notes.extend(got)
        return "created"
    except Exception:
        return "failed"


def _cli_post_json(opener, url: str, doc: dict, timeout: float = 10.0):
    """POST without following redirects. Returns (status, parsed JSON object or {})."""
    req = urllib.request.Request(url, data=json.dumps(doc).encode("utf-8"), method="POST",
                                 headers={"content-type": "application/json", "user-agent": f"redme-shield-cli/{SDK_VERSION}"})
    try:
        with opener.open(req, timeout=timeout) as r:
            status = getattr(r, "status", 200)
            raw = r.read(1024 * 1024 + 1)
    except urllib.error.HTTPError as e:
        status = e.code
        raw = b""
        e.close()
    try:
        got = json.loads(raw[:1024 * 1024].decode("utf-8")) if raw else {}
    except ValueError:
        got = {}
    return status, got if isinstance(got, dict) else {}


def _cli_browser_command(platform: str, href: str, env=None) -> list:
    """The command that opens an address, by absolute path where the platform looks in the current folder first (Windows)
    or has one fixed place for it (macOS)."""
    env = os.environ if env is None else env
    if platform == "darwin":
        return ["/usr/bin/open", href]
    if platform in ("win32", "nt"):
        root = env.get("SystemRoot") or env.get("windir") or "C:\\Windows"
        return [root.rstrip("\\/") + "\\System32\\rundll32.exe", "url.dll,FileProtocolHandler", href]
    return ["xdg-open", href]


def _cli_open_browser(raw_url: str) -> bool:
    import subprocess
    import urllib.parse
    try:
        u = urllib.parse.urlsplit(raw_url)
    except ValueError:
        return False
    if u.scheme != "https" and not (u.scheme == "http" and (u.hostname or "") in ("127.0.0.1", "localhost")):
        return False
    try:
        subprocess.Popen(_cli_browser_command("win32" if os.name == "nt" else sys.platform, raw_url), stdin=subprocess.DEVNULL,  # noqa: S603 - argument list, no shell
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return True
    except Exception:  # noqa: BLE001 - no browser: the URL is printed anyway
        return False


def _cli_init(argv: list[str], opener=None, sleep=None, clock=None, open_browser=None) -> int:
    """`python3 redmeshield.py init`: a seed in .env and, unless --offline, the browser pairing with Shield Pro / Ultra.
    The hooks let tests replace the network, the clock and the browser."""
    opener = opener or _OPENER
    sleep = sleep or time.sleep
    clock = clock or time.monotonic
    open_browser = open_browser or _cli_open_browser
    base_url = os.environ.get("REDME_SHIELD_URL") or "https://redme.ai"
    standalone = "--standalone" in argv or "--offline" in argv
    no_browser = "--no-browser" in argv
    app_slug = _cli_sanitize_slug(os.path.basename(os.getcwd()))
    for i, a in enumerate(argv):
        if a == "--url" and i + 1 < len(argv):
            base_url = argv[i + 1]
        elif a == "--app" and i + 1 < len(argv):
            app_slug = _cli_sanitize_slug(argv[i + 1].lower())
    base_url = re.sub(r"/+$", "", base_url)
    env_path = os.path.join(os.getcwd(), ".env")

    print(f"\n[Redme] Redme Shield v{VERSION} — open-source AI hacking shield (Python)")
    if not standalone:
        base_url = _cli_check_base_url(base_url)
        # The key that pairing issues has to be stored in .env: that is checked now, before anything is started.
        kind, why = _cli_check_env_writable(env_path)
        if kind == "symlink":
            print(f"  ! {_SYMLINK_NOTE}")
            print("  ! Pairing was not started: a key would have nowhere to go. Create a key in the console and set REDME_SHIELD_KEY_ID and REDME_SHIELD_SECRET in the file the link points to, or run this command where the real file is.")
            return 1
        if kind != "ok":
            print(f"  ✗ .env cannot be updated here ({why}). Pairing was not started, so no key was issued. Fix the permissions of .env or of this folder, then run init again.")
            return 1
    notes: list = []
    seed_state = _ensure_seed(env_path, notes)
    if seed_state == "created":
        print("  ✓ Wrote REDME_SHIELD_SEED to .env (keep it secret; use the same value on every instance).")
    elif seed_state == "symlink":
        print("  ! .env is a symbolic link and was left untouched. Set REDME_SHIELD_SEED (32+ random characters) in the file it points to.")
    elif seed_state == "failed":
        print("  ! Could not write REDME_SHIELD_SEED to .env; set it yourself to a random string of 32+ characters.")
    for n in notes:
        print(f"  ! {n}")
    if standalone:
        print("  ✓ Standalone mode ready. Add ShieldMiddleware in 1 line:")
        print("    from redmeshield import Shield, ShieldMiddleware")
        print("    app.add_middleware(ShieldMiddleware, shield=Shield.from_env())\n")
        return 0

    status, sess = _cli_post_json(opener, f"{base_url}/api/shield/cli/start", {"product": app_slug, "stack": "python"})
    if status < 200 or status > 299:
        raise RuntimeError(f"Could not start CLI pairing (HTTP {status})")
    if not all(isinstance(sess.get(k), str) for k in ("device_code", "poll_secret", "authorize_url")):
        raise RuntimeError("Could not start CLI pairing (unexpected answer from the server).")
    print("  -> Pair with Redme Shield Pro / Ultra (Zero Copy-Paste Browser OAuth)")
    print(f"     Verification Code : {_cli_printable(sess.get('user_code'), 40)}")
    print(f"     Authorization URL : {_cli_printable(sess['authorize_url'], 600)}")
    if not no_browser:
        approval = _cli_same_origin_address(sess["authorize_url"], base_url)
        if not approval:
            print(f"     ! The approval address is not on {base_url}, so your browser was not opened. Open it only if you trust it.")
        elif open_browser(approval):
            print('     Opened your browser automatically — click "Authorize" once to finish.')

    deadline = clock() + _cli_seconds(sess.get("expires_in"), 600.0)
    interval = max(1.5, _cli_seconds(sess.get("interval"), 2.0, 60.0))
    sys.stdout.write("     Waiting for browser approval ")
    sys.stdout.flush()
    paired = None
    while clock() < deadline:
        sleep(interval)
        status, body = _cli_post_json(opener, f"{base_url}/api/shield/cli/poll", {"device_code": sess["device_code"], "poll_secret": sess["poll_secret"]})
        if status in (404, 410):
            print("")
            raise RuntimeError("CLI pairing session expired.")
        if 300 <= status < 400:
            print("")
            raise RuntimeError(f"The server answered the pairing request with a redirect, which is not followed (HTTP {status}).")
        if body.get("status") == "approved" and isinstance(body.get("key_id"), str) and isinstance(body.get("secret"), str) and body["key_id"] and body["secret"]:
            if not _cli_valid_paired_key(body["key_id"], body["secret"]):
                print("")
                raise RuntimeError("The server sent a key in a format this release does not accept, so nothing was written. Create a key in the console and set REDME_SHIELD_KEY_ID and REDME_SHIELD_SECRET yourself.")
            paired = body
            break
        sys.stdout.write(".")
        sys.stdout.flush()
    print("")
    if not paired:
        raise RuntimeError("Timed out waiting for browser authorization.")

    try:
        state, got = _cli_upsert_env_file(env_path, {"REDME_SHIELD_URL": base_url, "REDME_SHIELD_KEY_ID": paired["key_id"], "REDME_SHIELD_SECRET": paired["secret"]})
    except OSError:
        raise RuntimeError(_WRITE_FAILED) from None
    if state == "symlink":
        print(f"  ! {_SYMLINK_NOTE}")
        print(f"    REDME_SHIELD_URL={base_url}  REDME_SHIELD_KEY_ID={_cli_printable(paired['key_id'], 80)}  REDME_SHIELD_SECRET=<create a new key in the console; this one was not stored>")
        return 1
    for n in got:
        if n not in notes:
            print(f"  ! {n}")
    print("[Redme] Paired & Configured Automatically — Zero Copy-Paste")
    print(f"  • Key ID : {_cli_printable(paired['key_id'], 80)} (secret written to .env, not shown)\n")
    return 0


if __name__ == "__main__":
    import sys as _sys
    try:  # installed with pip: the full command line (init, status, doctor, crawlers)
        from redme_shield.cli import main as _cli_main
    except ImportError:  # a copied single file: `init` only
        _cli_main = None
    if _cli_main is not None:
        _cli_main(_sys.argv[1:])
    if len(_sys.argv) > 1 and _sys.argv[1] == "init":
        try:
            _code = _cli_init(_sys.argv[2:])
        except KeyboardInterrupt:
            _code = 130
        except Exception as _e:  # noqa: BLE001 - one line, no traceback, no secret
            print(f"\n✗ {_cli_printable(_e, 300)}", file=_sys.stderr)
            _code = 1
        raise SystemExit(_code)
    print(f"Redme Shield Python Edge Engine v{VERSION} — Run 'python3 redmeshield.py init' to pair Redme Shield Pro / Ultra.")
