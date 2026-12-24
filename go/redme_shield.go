// Package redmeshield provides Redme Shield, an open-source shield against AI hacking (Go 1.21+, stdlib only, MIT License).
// Security & Responsible Disclosure: support@redme.ai (https://redme.ai/.well-known/security.txt)
//
// 1-Line Quickstart (net/http, Chi, Gin, Echo, stdlib):
//
//	http.ListenAndServe(":8080", redmeshield.FromEnv().Middleware(mux))
//
// Connect Redme Shield Pro / Ultra in 1 Click (npx redme-shield init or https://redme.ai/app?tab=shield):
//
//	export REDME_SHIELD_URL="https://redme.ai"
//	export REDME_SHIELD_KEY_ID="sk_..."
//	export REDME_SHIELD_SECRET="shs_..."
package redmeshield

import (
	"bufio"
	"bytes"
	"container/list"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	mrand "math/rand"
	"net"
	"net/http"
	"net/netip"
	neturl "net/url"
	"os"
	"regexp"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// Version is the wire-compatible family tag sent in payloads since 6.0.0. SDKVersion is the exact release,
// reported in the User-Agent so a paired console can flag outdated installs.
const (
	Version    = "6-oss"
	SDKVersion = "6.5.2"
)

// Input bounds (identical in the Node.js, Python and Go engines): every per-request string is cut to these lengths
// before any matching, so the cost of a request is bounded no matter what a client sends.
const (
	maxPath      = 2048
	maxUA        = 512
	maxAuth      = 4096
	maxQuery     = 4096
	maxXFF       = 1024
	maxRespBytes = 4 * 1024 * 1024

	canaryScanBytes  = 65536
	canaryMaxWindows = 32
	canaryMaxChecks  = 8 // candidates verified per request, over all headers, query and path together
	canaryMaxHeaders = 64
	// Places per request where the canary prefix stands with no canary after it. The two budgets keep a request
	// that is filled with look-alikes at a fixed cost.
	canaryMaxPrefixes = 256
	// Stands for the nonce when a request was filled with look-alike tokens (see look).
	canaryStuffed = "000000000000"
	// plantedKinds: the kinds of a planted canary, one letter each: an API key, a bearer token, a session token, a
	// reset token.
	plantedKinds = "kbsr"
	// Of the 20 reports the rule server is sent in a burst, the last ones only a returned canary may use.
	evReserve = 5

	// Live quarantines of one IPv6 /56 after which the next /64 of it is quarantined as the whole /56, and live
	// quarantines of one IPv4 /24 or IPv6 /48 after which the next one is not told apart (for IPv6: the whole /48 is
	// quarantined when Options.QuarantineWiden is "48").
	quarantineWide56After = 8
	quarantinePerSubnet   = 64
	// Most wide quarantines (a /56 or a /48 each) held at once.
	quarantineWideMax = 1024
)

// Decoy table. The same JSON text is embedded in the Node.js, Python and Go engines (one generated source), so the
// three cannot drift: "paths" maps a request path to a kind, "kinds" holds the content type and one or more
// bodies for that kind. Every path is one that public scanner wordlists probe and that an application
// has no reason to serve. Placeholders: {T} canary, {B} base64("ci:" + canary), {H} 40 hex characters,
// {N} operator notice (empty unless DecoyNotice is set).
const decoySpecJSON = "{\"kinds\":{\"actuator_env\":[\"application/json; charset=utf-8\",[\"{\\\"activeProfiles\\\":[\\\"prod\\\"],\\\"propertySources\\\":[{\\\"name\\\":\\\"server.ports\\\",\\\"properties\\\":{\\\"local.server.port\\\":{\\\"value\\\":8080}}},{\\\"name\\\":\\\"systemEnvironment\\\",\\\"properties\\\":{\\\"SPRING_DATASOURCE_URL\\\":{\\\"value\\\":\\\"jdbc:postgresql://{W0}:5432/{W2}\\\",\\\"origin\\\":\\\"System Environment Property \\\\\\\"SPRING_DATASOURCE_URL\\\\\\\"\\\"},\\\"SPRING_DATASOURCE_USERNAME\\\":{\\\"value\\\":\\\"{W1}\\\",\\\"origin\\\":\\\"System Environment Property \\\\\\\"SPRING_DATASOURCE_USERNAME\\\\\\\"\\\"},\\\"SPRING_DATASOURCE_PASSWORD\\\":{\\\"value\\\":\\\"{P}\\\",\\\"origin\\\":\\\"System Environment Property \\\\\\\"SPRING_DATASOURCE_PASSWORD\\\\\\\"\\\"}}}]}\"]],\"aws_config\":[\"text/plain; charset=utf-8\",[\"[default]\\nregion = us-east-1\\noutput = json\\n\",\"[default]\\nregion = ap-northeast-2\\noutput = json\\n[profile deploy]\\nregion = ap-northeast-2\\n\"]],\"aws_credentials\":[\"text/plain; charset=utf-8\",[\"{N}[default]\\naws_access_key_id = {T2}\\naws_secret_access_key = {T}\\n\"]],\"ci\":[\"text/plain; charset=utf-8\",[\"stages:\\n  - build\\n  - deploy\\n\\nvariables:\\n  DEPLOY_TOKEN: \\\"{T}\\\"\\n\\nbuild:\\n  stage: build\\n  script:\\n    - npm ci\\n    - npm run build\\n\\ndeploy:\\n  stage: deploy\\n  script:\\n    - ./deploy.sh\\n  only:\\n    - main\\n\"]],\"docker\":[\"application/json; charset=utf-8\",[\"{\\n\\t\\\"auths\\\": {\\n\\t\\t\\\"registry.internal\\\": {\\n\\t\\t\\t\\\"auth\\\": \\\"{B}\\\"\\n\\t\\t}\\n\\t}\\n}\\n\"]],\"env\":[\"text/plain; charset=utf-8\",[\"{N}APP_ENV=production\\nAPP_DEBUG=false\\nDATABASE_URL=postgres://{W1}:{P}@{W0}:5432/{W2}\\nREDIS_URL=redis://cache.internal:6379/0\\nSERVICE_API_KEY={T}\\n\",\"{N}NODE_ENV=production\\nPORT=8080\\nDB_HOST={W0}\\nDB_USER={W1}\\nDB_NAME={W2}\\nDB_PASSWORD={P}\\nJWT_SECRET={T}\\n\"]],\"git_config\":[\"text/plain; charset=utf-8\",[\"[core]\\n\\trepositoryformatversion = 0\\n\\tfilemode = true\\n\\tbare = false\\n\\tlogallrefupdates = true\\n[remote \\\"origin\\\"]\\n\\turl = https://{W5}:{G}@{W3}/{W4}.git\\n\\tfetch = +refs/heads/*:refs/remotes/origin/*\\n[branch \\\"{W6}\\\"]\\n\\tremote = origin\\n\\tmerge = refs/heads/{W6}\\n\"]],\"git_head\":[\"text/plain; charset=utf-8\",[\"ref: refs/heads/{W6}\\n\"]],\"git_logs\":[\"text/plain; charset=utf-8\",[\"0000000000000000000000000000000000000000 {H} {W5} <{W5}@{W3}> {TS} +0000\\tclone: from https://{W5}:{G}@{W3}/{W4}.git\\n\"]],\"htpasswd\":[\"text/plain; charset=utf-8\",[\"admin:{T}\\n\"]],\"kube\":[\"text/plain; charset=utf-8\",[\"apiVersion: v1\\nkind: Config\\nclusters:\\n- cluster:\\n    server: https://k8s.internal:6443\\n  name: prod\\ncontexts:\\n- context:\\n    cluster: prod\\n    user: deploy\\n  name: prod\\ncurrent-context: prod\\nusers:\\n- name: deploy\\n  user:\\n    token: {T}\\n\"]],\"npmrc\":[\"text/plain; charset=utf-8\",[\"registry=https://registry.internal/\\n//registry.internal/:_authToken={T}\\nalways-auth=true\\n\"]],\"php\":[\"text/plain; charset=utf-8\",[\"<?php\\n{N}define( 'DB_NAME', 'wordpress' );\\ndefine( 'DB_USER', 'wp' );\\ndefine( 'DB_PASSWORD', '{T}' );\\ndefine( 'DB_HOST', 'wp-db.internal' );\\ndefine( 'DB_CHARSET', 'utf8mb4' );\\ndefine( 'AUTH_KEY', '{T2}' );\\n$table_prefix = 'wp_';\\ndefine( 'WP_DEBUG', false );\\nif ( ! defined( 'ABSPATH' ) ) {\\n\\tdefine( 'ABSPATH', __DIR__ . '/' );\\n}\\nrequire_once ABSPATH . 'wp-settings.php';\\n\"]],\"sftp\":[\"application/json; charset=utf-8\",[\"{\\n    \\\"name\\\": \\\"production\\\",\\n    \\\"host\\\": \\\"sftp.internal\\\",\\n    \\\"protocol\\\": \\\"sftp\\\",\\n    \\\"port\\\": 22,\\n    \\\"username\\\": \\\"deploy\\\",\\n    \\\"password\\\": \\\"{T}\\\",\\n    \\\"remotePath\\\": \\\"/var/www/app\\\",\\n    \\\"uploadOnSave\\\": false\\n}\\n\"]],\"sql\":[\"text/plain; charset=utf-8\",[\"--\\n-- PostgreSQL database dump\\n--\\n\\n-- Dumped from database version 15.6\\n-- Dumped by pg_dump version 15.6\\n\\n-- Started on {DT} UTC\\n\\n{N}SET statement_timeout = 0;\\nSET client_encoding = 'UTF8';\\n\\n--\\n-- Name: {W2}; Type: DATABASE; Schema: -; Owner: {W1}\\n--\\n\\n\\\\connect {W2}\\n\\n--\\n-- Name: api_keys; Type: TABLE; Schema: public; Owner: {W1}\\n--\\n\\nCREATE TABLE public.api_keys (\\n    id integer NOT NULL,\\n    token character varying(64) NOT NULL\\n);\\n\\nALTER TABLE public.api_keys OWNER TO {W1};\\n\\n--\\n-- Data for Name: api_keys; Type: TABLE DATA; Schema: public; Owner: {W1}\\n--\\n\\nCOPY public.api_keys (id, token) FROM stdin;\\n1\\t{T}\\n\\\\.\\n\\n-- Completed on {DT} UTC\\n\\n--\\n-- PostgreSQL database dump complete\\n--\\n\"]],\"ssh\":[\"text/plain; charset=utf-8\",[\"# moved to the deploy vault\\n# vault token: {T}\\n\"]],\"svn\":[\"text/plain; charset=utf-8\",[\"12\\n\"]]},\"paths\":{\"/.aws/config\":\"aws_config\",\"/.aws/credentials\":\"aws_credentials\",\"/.docker/config.json\":\"docker\",\"/.env\":\"env\",\"/.env.backup\":\"env\",\"/.env.bak\":\"env\",\"/.env.dev\":\"env\",\"/.env.local\":\"env\",\"/.env.prod\":\"env\",\"/.env.production\":\"env\",\"/.env.save\":\"env\",\"/.git/config\":\"git_config\",\"/.git/head\":\"git_head\",\"/.git/logs/head\":\"git_logs\",\"/.gitlab-ci.yml\":\"ci\",\"/.htpasswd\":\"htpasswd\",\"/.kube/config\":\"kube\",\"/.npmrc\":\"npmrc\",\"/.ssh/id_ed25519\":\"ssh\",\"/.ssh/id_rsa\":\"ssh\",\"/.svn/entries\":\"svn\",\"/.travis.yml\":\"ci\",\"/.vscode/sftp.json\":\"sftp\",\"/actuator/env\":\"actuator_env\",\"/backup.sql\":\"sql\",\"/database.sql\":\"sql\",\"/db.sql\":\"sql\",\"/dump.sql\":\"sql\",\"/id_rsa\":\"ssh\",\"/sftp-config.json\":\"sftp\",\"/wp-config.php\":\"php\",\"/wp-config.php.bak\":\"php\",\"/wp-config.php.old\":\"php\"},\"world\":[[\"db.internal\",\"db01.internal\",\"pg.internal\",\"sql.internal\",\"database.internal\",\"db-primary.internal\",\"rds.internal\",\"dbhost.internal\"],[\"app\",\"appuser\",\"webapp\",\"svc_app\",\"api\",\"backend\",\"service\",\"web\"],[\"app\",\"appdb\",\"app_production\",\"main\",\"production\",\"core\",\"webapp\",\"service\"],[\"git.internal\",\"scm.internal\",\"gitlab.internal\",\"code.internal\"],[\"platform/app\",\"web/site\",\"backend/api\",\"infra/deploy\",\"team/service\",\"core/web\"],[\"ci\",\"deploy\",\"gitlab-ci\",\"builder\"],[\"main\",\"master\"]]}"

const crawlerSpecJSON = "{\"date\":\"2026-12-14\",\"ops\":[[\"googlebot\",317,\"34.22.85.0/27 34.64.82.64/28 34.65.242.112/28 34.80.50.80/28 34.88.194.0/28 34.89.10.80/28 34.89.198.80/28 34.96.162.48/28 34.100.182.96/28 34.101.50.144/28 34.118.66.0/28 34.118.254.0/28 34.126.178.96/28 34.146.150.144/28 34.147.110.144/28 34.151.74.144/28 34.152.50.64/28 34.154.114.144/28 34.155.98.32/28 34.165.18.176/28 34.175.160.64/28 34.176.130.16/28 35.247.243.240/28 66.249.64.0/23 66.249.66.0/24 66.249.67.0/26 66.249.67.64/27 66.249.68.0/22 66.249.72.0/22 66.249.76.0/23 66.249.78.0/24 66.249.79.0/26 66.249.79.64/27 66.249.79.128/25 192.178.4.0/24 192.178.5.0/27 192.178.6.0/23 2001:4860:4801:2::/64 2001:4860:4801:c::/64 2001:4860:4801:f::/64 2001:4860:4801:10::/60 2001:4860:4801:20::/59 2001:4860:4801:40::/61 2001:4860:4801:48::/62 2001:4860:4801:4c::/63 2001:4860:4801:4e::/64 2001:4860:4801:50::/61 2001:4860:4801:58::/63 2001:4860:4801:60::/59 2001:4860:4801:80::/61 2001:4860:4801:88::/64 2001:4860:4801:90::/61 2001:4860:4801:a0::/61 2001:4860:4801:a8::/62 2001:4860:4801:ac::/63 2001:4860:4801:ae::/64 2001:4860:4801:b0::/62 2001:4860:4801:b4::/63 2001:4860:4801:b6::/64\"],[\"google-special\",272,\"66.249.87.0/24 66.249.89.0/24 66.249.90.0/23 66.249.92.0/24 72.14.199.0/24 74.125.148.0/23 74.125.150.0/25 74.125.150.128/26 74.125.150.192/27 74.125.151.0/24 74.125.216.0/22 108.177.2.0/24 192.178.16.0/24 192.178.17.0/27 209.85.238.0/24 2001:4860:4801:2008::/64 2001:4860:4801:200c::/63 2001:4860:4801:2010::/60 2001:4860:4801:2020::/59 2001:4860:4801:2040::/61 2001:4860:4801:2048::/62 2001:4860:4801:204c::/63 2001:4860:4801:204e::/64 2001:4860:4801:2050::/62 2001:4860:4801:2054::/63 2001:4860:4801:2056::/64 2001:4860:4801:2060::/59 2001:4860:4801:2080::/61 2001:4860:4801:2088::/64 2001:4860:4801:2090::/61 2001:4860:4801:20a0::/62 2001:4860:4801:20a4::/63 2001:4860:4801:20a6::/64 2001:4860:4801:20b0::/62 2001:4860:4801:20b4::/63 2001:4860:4801:20b6::/64\"],[\"google-fetchers\",504,\"64.233.172.0/23 66.102.6.0/23 66.102.8.0/23 66.249.80.0/22 66.249.84.0/24 66.249.85.0/25 66.249.85.128/26 66.249.88.0/24 66.249.93.0/24 74.125.208.0/24 74.125.209.0/25 74.125.209.128/26 74.125.209.192/27 74.125.210.0/24 74.125.211.0/25 74.125.212.0/24 74.125.213.0/25 74.125.214.0/23 142.250.32.0/24 142.250.33.0/25 142.250.33.128/27 172.253.180.0/26 172.253.180.64/27 172.253.181.0/24 172.253.182.0/25 172.253.182.128/27 172.253.183.0/24 192.178.8.0/25 192.178.8.128/27 192.178.9.0/24 192.178.10.0/25 192.178.10.128/27 192.178.11.0/24 192.178.12.0/25 192.178.12.128/26 192.178.12.192/27 192.178.13.0/24 192.178.14.0/27 192.178.15.0/24 2001:4860:4801:4004::/64 2001:4860:4801:4008::/63 2001:4860:4801:400f::/64 2001:4860:4801:4010::/64 2001:4860:4801:4015::/64 2001:4860:4801:4016::/63 2001:4860:4801:4018::/64 2001:4860:4801:401a::/63 2001:4860:4801:401c::/64 2001:4860:4801:4020::/61 2001:4860:4801:4028::/62 2001:4860:4801:4030::/60 2001:4860:4801:4040::/59 2001:4860:4801:4060::/61 2001:4860:4801:4068::/62 2001:4860:4801:406c::/63 2001:4860:4801:406e::/64 2001:4860:4801:4070::/60 2001:4860:4801:4080::/61 2001:4860:4801:4088::/62 2001:4860:4801:4090::/62 2001:4860:4801:4094::/63 2001:4860:4801:4096::/64 2001:4860:4801:40a0::/62 2001:4860:4801:40a4::/64 2001:4860:4801:40b0::/61 2001:4860:4801:40b8::/63 2001:4860:4801:40ba::/64 2001:4860:4801:40c0::/62 2001:4860:4801:40c4::/63 2001:4860:4801:40c6::/64 2001:4860:4801:40d0::/60 2001:4860:4801:40e0::/62 2001:4860:4801:40f0::/60 2001:4860:4801:4100::/61 2001:4860:4801:4110::/62 2001:4860:4801:4114::/64 2001:4860:4801:4120::/60 2001:4860:4801:4130::/62 2001:4860:4801:4134::/63 2001:4860:4801:4136::/64 2001:4860:4801:4140::/61 2001:4860:4801:4150::/61 2001:4860:4801:4158::/62 2001:4860:4801:415c::/63 2001:4860:4801:415e::/64 2001:4860:4801:4160::/61 2001:4860:4801:4168::/62\"],[\"google-agents\",20,\"74.125.232.0/25 136.121.16.0/24 136.121.24.0/21 136.121.40.0/21 136.122.0.0/16 2001:4860:c::/121\"],[\"bingbot\",29,\"13.66.139.0/24 13.66.144.0/24 13.67.10.16/28 13.69.66.240/28 13.71.172.224/28 20.15.133.160/27 20.36.108.32/28 20.43.120.16/28 20.74.197.0/28 20.79.107.240/28 20.125.163.80/28 40.77.139.0/25 40.77.167.0/24 40.77.177.0/24 40.77.178.0/23 40.77.188.0/22 40.77.202.0/24 40.79.131.208/28 40.79.186.176/28 51.105.67.0/28 52.130.224.112/28 52.167.144.0/24 52.231.148.0/28 65.55.210.0/24 139.217.52.0/28 157.55.39.0/24 191.233.204.224/28 199.30.24.0/23 207.46.13.0/24\"],[\"applebot\",24,\"17.166.20.0/22 17.166.24.0/23 17.166.150.0/23 17.166.152.0/22 17.166.192.48/28 17.166.232.0/22 17.166.236.0/23 17.166.240.48/28 17.166.248.48/28 17.241.193.160/27 17.241.200.160/27 17.241.208.160/27\"],[\"gptbot\",18,\"4.227.36.0/25 20.125.66.80/28 20.171.206.0/23 52.230.152.0/24 74.7.175.128/25 74.7.227.0/24 74.7.228.0/25 74.7.230.0/25 74.7.241.0/24 74.7.242.0/25 74.7.243.128/25 74.7.244.0/25 132.196.86.0/24 172.182.202.0/25 172.182.207.0/25\"],[\"oai-searchbot\",39,\"4.227.36.0/25 13.66.216.176/28 20.14.99.96/28 20.25.151.224/28 20.42.10.176/28 20.168.18.32/28 20.169.6.224/28 20.169.7.48/28 20.169.77.0/25 20.171.53.224/28 20.171.123.64/28 23.102.145.48/28 40.67.175.0/25 40.90.214.16/28 51.8.102.0/24 74.7.175.128/25 74.7.228.0/23 74.7.230.0/25 74.7.241.128/25 74.7.242.128/25 74.7.243.0/25 74.7.244.0/25 104.210.140.128/28 135.234.64.0/24 172.182.193.80/28 172.182.193.224/28 172.182.194.32/28 172.182.194.144/28 172.182.195.48/28 172.182.209.208/28 172.182.211.192/28 172.182.213.192/28 172.182.224.0/28 172.203.190.80/28 172.203.190.112/28 172.203.190.128/28\"],[\"chatgpt-user\",364,\"4.151.71.176/28 4.151.119.48/28 4.184.61.192/28 4.189.118.208/28 4.189.119.48/28 4.193.45.192/28 4.197.22.112/28 4.197.64.0/27 4.197.64.48/28 4.197.64.64/28 4.197.115.112/28 4.201.52.48/28 4.201.58.144/28 4.201.67.32/28 4.201.102.32/27 4.201.102.96/28 4.201.232.64/28 4.205.27.128/28 4.205.128.176/28 4.218.24.64/28 4.226.200.16/28 4.226.226.32/28 4.228.101.112/28 4.232.94.208/28 9.129.0.0/16 9.160.34.144/28 9.160.36.16/28 9.160.96.16/28 9.160.107.48/28 9.160.107.112/28 9.160.128.16/28 9.160.128.64/28 9.160.163.128/28 9.163.101.48/28 9.205.8.48/28 9.205.8.64/28 9.205.25.128/28 9.205.30.128/27 9.205.30.176/28 9.205.93.224/27 9.205.94.0/28 9.205.94.144/28 9.205.128.32/27 9.223.181.208/28 9.234.96.192/28 9.234.97.96/28 13.65.138.112/28 13.67.72.16/28 13.71.2.208/28 13.76.32.208/28 13.76.116.80/28 13.78.76.112/28 13.83.167.128/28 13.83.237.176/28 20.15.237.208/28 20.17.108.192/28 20.24.18.144/28 20.24.189.176/28 20.41.226.160/28 20.45.178.144/28 20.52.118.0/28 20.55.229.144/28 20.56.38.160/28 20.57.199.192/28 20.59.229.32/28 20.63.180.96/28 20.63.221.64/28 20.65.156.80/28 20.65.170.144/28 20.68.151.224/28 20.70.48.32/28 20.78.100.240/28 20.78.130.48/28 20.78.132.48/28 20.78.197.96/28 20.80.77.144/28 20.83.39.160/28 20.83.243.176/28 20.89.220.64/28 20.98.18.80/28 20.102.212.144/28 20.113.211.112/28 20.113.225.112/28 20.118.254.192/26 20.125.112.224/28 20.125.144.144/28 20.161.75.208/28 20.165.109.32/28 20.168.7.192/28 20.169.73.32/28 20.169.73.64/28 20.169.78.48/28 20.169.78.64/28 20.169.78.128/28 20.169.78.160/28 20.169.78.192/28 20.169.86.224/27 20.169.118.16/28 20.170.184.16/28 20.170.184.32/27 20.170.184.64/27 20.172.29.32/28 20.189.206.112/28 20.192.5.176/28 20.194.1.0/28 20.195.206.224/28 20.196.92.176/28 20.196.213.160/28 20.197.251.144/28 20.199.211.160/28 20.199.242.0/28 20.199.243.192/28 20.200.212.240/28 20.203.190.208/28 20.204.112.64/28 20.206.101.192/28 20.206.103.80/28 20.208.196.80/28 20.210.211.192/28 20.212.62.208/28 20.215.187.208/28 20.215.219.128/28 20.215.219.160/28 20.215.219.208/28 20.218.30.240/28 20.218.31.128/28 20.218.47.192/26 20.219.29.208/28 20.219.30.112/28 20.219.71.192/28 20.219.161.192/28 20.219.184.96/28 20.221.78.80/28 20.222.28.96/28 20.222.36.192/28 20.222.59.224/28 20.226.108.176/28 20.227.140.32/28 20.228.106.176/28 20.235.87.224/28 20.235.167.48/28 20.249.63.208/28 20.250.6.128/28 20.250.136.64/28 20.254.201.208/28 23.98.142.176/28 23.98.186.64/28 23.98.186.96/28 23.98.186.176/28 23.98.186.192/28 23.101.217.176/28 23.102.140.144/28 23.102.141.32/28 40.67.164.144/28 40.74.200.208/28 40.74.202.80/28 40.81.67.96/28 40.81.234.144/28 40.84.221.208/28 40.84.221.224/28 40.116.73.208/28 40.119.36.240/28 40.124.155.160/28 40.124.161.0/28 40.124.164.32/28 40.124.218.208/28 40.124.218.224/28 40.124.227.208/28 40.124.234.176/28 40.124.249.160/27 48.210.238.0/28 48.215.128.176/28 48.215.128.192/28 48.221.40.176/28 48.221.184.80/28 48.221.184.96/28 51.8.155.48/28 51.8.155.112/28 51.57.0.96/28 51.57.158.96/27 51.57.158.128/27 51.57.163.16/28 51.57.163.32/28 51.59.24.64/27 51.59.48.80/28 51.107.73.176/28 51.116.2.80/28 51.116.221.96/28 51.142.84.16/28 52.141.1.0/28 52.141.1.208/28 52.141.20.16/28 52.147.52.144/28 52.148.4.16/28 52.148.129.32/28 52.156.77.144/28 52.159.227.32/28 52.159.249.96/28 52.161.49.96/28 52.165.212.48/28 52.172.129.160/28 52.173.219.96/27 52.173.221.16/28 52.173.221.176/28 52.173.221.208/28 52.173.234.16/28 52.173.234.80/28 52.173.235.0/28 52.176.139.64/28 52.183.217.240/28 52.190.137.16/28 52.190.137.144/28 52.190.139.48/28 52.190.142.64/28 52.190.190.16/28 52.190.251.112/28 52.225.75.208/28 52.231.30.48/28 52.231.34.176/28 52.231.39.144/28 52.231.50.64/28 52.236.94.144/28 52.241.146.208/28 52.242.132.224/27 52.248.46.224/28 52.253.140.64/28 52.255.109.80/28 52.255.109.96/28 52.255.109.144/28 52.255.111.0/28 52.255.111.80/28 57.153.213.64/28 57.154.174.112/28 57.154.175.0/28 57.154.187.32/28 68.154.28.96/28 68.220.57.64/28 68.221.77.176/28 68.221.180.96/28 70.153.32.16/28 70.153.32.32/28 70.153.87.224/28 70.153.189.192/28 70.156.152.96/28 74.7.35.48/28 74.7.35.112/28 74.7.36.64/27 74.7.36.96/28 74.7.36.128/27 74.7.36.224/28 74.7.104.240/28 74.7.108.96/28 74.152.51.224/28 74.152.65.144/28 74.152.67.176/28 74.159.8.16/28 74.159.51.96/28 74.159.127.128/28 74.161.200.96/28 74.224.217.64/28 74.226.253.160/28 74.248.37.160/28 85.211.128.16/28 85.211.128.32/28 104.44.128.240/28 104.208.184.192/28 104.210.139.192/28 104.210.139.224/28 104.210.140.16/28 128.85.198.32/28 132.196.82.48/28 134.33.102.192/28 134.138.52.16/28 134.138.52.64/28 134.138.52.96/28 134.138.52.128/28 134.138.57.64/27 134.138.57.176/28 134.138.58.32/28 134.149.233.80/28 135.13.64.240/28 135.116.84.112/28 135.116.136.160/28 135.119.98.112/28 135.220.73.208/28 135.220.73.240/28 135.233.181.16/28 135.237.131.208/28 135.237.133.48/28 137.135.191.176/28 138.91.46.96/28 145.132.136.96/28 158.158.5.32/28 158.158.7.32/28 158.158.103.32/28 168.63.252.240/28 172.132.67.96/28 172.134.248.0/27 172.162.248.64/28 172.170.1.80/28 172.170.225.0/28 172.170.241.80/28 172.172.206.48/28 172.175.152.224/28 172.178.140.144/28 172.178.141.112/28 172.178.141.128/28 172.183.143.224/28 172.183.222.128/28 172.192.112.208/28 172.197.160.192/28 172.197.163.32/28 172.197.202.176/28 172.197.203.16/28 172.198.52.224/27 172.198.58.176/28 172.198.78.192/28 172.198.79.112/28 172.198.161.128/28 172.199.137.80/28 172.202.52.96/28 172.204.18.48/28 172.204.28.224/28 172.204.29.176/28 172.204.29.192/28 172.204.96.80/28 172.205.189.192/28 172.206.38.240/28 172.207.1.32/28 172.212.172.160/28 172.212.231.96/27 172.215.215.32/28 191.232.238.96/28 191.233.197.0/28 191.233.199.160/28 191.234.167.144/28 191.235.99.160/28 191.237.249.64/28\"],[\"oai-adsbot\",2,\"20.168.90.128/25 130.131.229.128/25\"],[\"anthropic\",15,\"34.152.124.140/32 34.153.21.190/32 34.162.27.34/32 34.162.86.102/32 34.162.90.102/32 34.162.111.78/32 34.162.153.71/32 34.162.191.81/32 34.162.230.222/32 34.162.244.71/32 34.186.252.4/32 136.79.143.251/32 136.83.20.215/32 153.61.208.192/27 216.73.216.0/22\"],[\"perplexitybot\",21,\"3.41.218.160/29 3.222.232.239/32 3.224.62.45/32 18.97.1.228/32 18.97.9.96/29 18.210.92.235/32 107.20.236.150/32\"],[\"perplexity-user\",10,\"18.97.43.80/29 34.193.163.52/32 44.208.221.197/32\"],[\"duckduckbot\",486,\"4.144.148.23/32 4.144.182.50/32 4.144.227.142/32 4.144.251.39/32 4.149.142.7/32 4.149.159.71/32 4.149.159.102/32 4.149.216.220/32 4.150.142.218/32 4.154.193.167/32 4.156.30.123/32 4.156.136.79/32 4.156.154.107/32 4.157.77.76/32 4.172.49.103/32 4.177.16.196/32 4.182.10.198/32 4.182.131.108/32 4.195.133.120/32 4.201.125.59/32 4.201.141.71/32 4.201.197.203/32 4.201.206.133/32 4.201.220.8/32 4.207.220.92/32 4.209.224.56/32 4.213.46.14/32 4.226.40.135/32 4.228.76.163/32 4.237.155.54/32 4.237.244.80/32 4.242.119.13/32 4.246.10.252/32 4.248.234.26/32 4.249.216.104/32 4.249.223.51/32 4.249.238.11/32 4.254.123.56/32 4.255.35.121/32 4.255.39.80/32 13.86.35.212/32 13.89.106.77/32 13.90.178.139/32 20.3.1.178/32 20.3.60.212/32 20.8.252.26/32 20.9.114.242/32 20.12.141.99/32 20.12.249.123/32 20.12.252.21/32 20.13.44.19/32 20.15.142.178/32 20.23.88.231/32 20.29.149.44/32 20.29.154.56/32 20.40.133.240/32 20.40.147.172/32 20.43.150.85/32 20.43.150.93/32 20.43.152.28/32 20.43.172.120/32 20.44.222.1/32 20.49.129.236/32 20.49.136.28/32 20.50.48.159/32 20.50.48.192/32 20.50.49.0/32 20.50.49.25/32 20.50.49.40/32 20.50.49.55/32 20.50.49.237/32 20.50.50.46/32 20.50.50.118/32 20.50.50.121/32 20.50.50.123/32 20.50.50.130/32 20.50.50.134/32 20.50.50.145/32 20.50.50.146/32 20.50.50.163/32 20.50.168.91/32 20.53.78.106/32 20.53.78.123/32 20.53.78.138/32 20.53.78.144/32 20.53.78.236/32 20.53.91.2/32 20.53.92.211/32 20.53.134.160/32 20.54.224.39/32 20.56.197.58/32 20.56.197.63/32 20.59.0.65/32 20.61.34.40/32 20.61.142.192/32 20.62.224.44/32 20.64.185.45/32 20.69.74.250/32 20.69.129.205/32 20.69.131.45/32 20.69.138.149/32 20.69.138.189/32 20.69.144.137/32 20.69.146.171/32 20.69.147.21/32 20.69.171.204/32 20.71.12.143/32 20.71.69.210/32 20.72.197.110/32 20.72.203.250/32 20.72.218.29/32 20.72.221.33/32 20.72.221.45/32 20.72.225.13/32 20.72.242.93/32 20.72.242.209/32 20.73.132.240/32 20.73.202.147/32 20.75.144.152/32 20.75.254.61/32 20.77.146.108/32 20.79.226.26/32 20.79.238.198/32 20.79.239.66/32 20.80.114.203/32 20.80.120.41/32 20.80.129.80/32 20.80.135.7/32 20.80.156.88/32 20.81.115.13/32 20.82.24.207/32 20.84.138.61/32 20.84.219.45/32 20.84.251.223/32 20.85.138.75/32 20.85.167.56/32 20.85.187.146/32 20.88.168.65/32 20.93.28.24/32 20.93.49.96/32 20.99.154.113/32 20.99.255.235/32 20.100.136.36/32 20.100.140.155/32 20.101.17.173/32 20.102.34.205/32 20.109.129.162/32 20.109.130.190/32 20.109.241.18/32 20.112.58.44/32 20.113.3.121/32 20.113.14.159/32 20.115.181.187/32 20.118.11.251/32 20.119.127.146/32 20.121.75.32/32 20.166.171.150/32 20.170.75.54/32 20.175.232.228/32 20.185.79.15/32 20.185.79.47/32 20.190.21.172/32 20.191.44.16/32 20.191.44.22/32 20.191.44.119/32 20.191.44.234/32 20.191.45.212/32 20.193.12.126/32 20.193.24.10/32 20.193.24.251/32 20.193.25.197/32 20.193.27.215/32 20.193.45.113/32 20.195.58.189/32 20.195.108.47/32 20.197.209.11/32 20.197.209.27/32 20.198.132.126/32 20.198.152.208/32 20.201.15.208/32 20.204.228.200/32 20.204.240.172/32 20.204.241.148/32 20.204.242.19/32 20.204.242.101/32 20.204.243.55/32 20.204.246.81/32 20.204.246.254/32 20.207.72.11/32 20.207.72.21/32 20.207.72.110/32 20.207.72.113/32 20.207.97.190/32 20.207.99.197/32 20.207.107.181/32 20.207.117.66/32 20.212.90.107/32 20.212.139.34/32 20.216.200.223/32 20.219.43.246/32 20.219.45.67/32 20.219.45.190/32 20.221.10.115/32 20.221.84.185/32 20.226.133.105/32 20.231.254.179/32 20.232.51.46/32 20.232.249.95/32 20.236.40.93/32 20.236.195.196/32 20.236.198.192/32 20.236.227.113/32 20.236.233.23/32 20.236.247.180/32 20.237.1.51/32 20.241.135.19/32 20.241.147.151/32 20.241.153.203/32 20.241.164.5/32 20.241.241.100/32 20.242.133.53/32 20.242.135.165/32 20.242.211.139/32 20.242.215.53/32 20.242.237.240/32 20.246.132.168/32 20.246.225.34/32 20.247.235.11/32 20.250.51.113/32 20.252.9.6/32 20.252.16.193/32 20.252.41.18/32 20.252.63.162/32 20.252.88.10/32 20.253.59.76/32 20.253.96.199/32 20.253.114.51/32 40.64.67.220/32 40.64.78.45/32 40.64.88.145/32 40.64.105.247/32 40.64.106.11/32 40.64.106.152/32 40.65.78.86/32 40.76.162.17/32 40.76.162.191/32 40.76.162.208/32 40.76.162.247/32 40.76.163.7/32 40.76.163.23/32 40.76.173.151/32 40.81.250.205/32 40.82.218.203/32 40.88.21.235/32 40.88.195.62/32 40.89.243.175/32 40.114.182.45/32 40.114.182.153/32 40.114.182.172/32 40.114.183.88/32 40.114.183.196/32 40.114.183.251/32 40.119.232.50/32 40.119.232.146/32 40.119.232.215/32 40.119.232.218/32 40.119.232.251/32 40.121.121.54/32 40.127.154.196/32 48.192.16.86/32 48.192.74.178/32 48.200.33.227/32 48.202.155.200/32 48.202.171.124/32 48.204.32.87/32 48.206.18.152/32 48.217.23.236/32 48.217.129.210/32 48.217.212.89/32 48.223.209.110/32 51.8.31.28/32 51.8.71.117/32 51.8.253.152/32 51.104.144.31/32 51.104.146.225/32 51.104.146.235/32 51.104.160.167/32 51.104.160.177/32 51.104.161.32/32 51.104.162.149/32 51.104.163.250/32 51.104.164.109/32 51.104.164.147/32 51.104.164.189/32 51.104.164.215/32 51.104.166.111/32 51.104.167.19/32 51.104.167.52/32 51.104.167.54/32 51.104.167.61/32 51.104.167.71/32 51.104.167.87/32 51.104.167.88/32 51.104.167.95/32 51.104.167.96/32 51.104.167.104/32 51.104.167.110/32 51.104.180.26/32 51.104.180.47/32 51.104.180.53/32 51.107.40.209/32 51.116.131.221/32 51.120.48.122/32 51.138.90.161/32 51.138.90.206/32 51.138.90.233/32 51.143.114.45/32 51.145.185.16/32 52.142.24.149/32 52.142.26.175/32 52.143.95.162/32 52.143.95.204/32 52.143.241.111/32 52.143.242.6/32 52.143.243.117/32 52.143.244.81/32 52.143.247.235/32 52.146.57.51/32 52.146.58.236/32 52.146.59.12/32 52.146.59.154/32 52.146.59.156/32 52.146.63.80/32 52.148.161.87/32 52.148.165.38/32 52.149.25.43/32 52.149.28.18/32 52.149.28.83/32 52.149.30.45/32 52.149.56.151/32 52.149.58.27/32 52.149.58.69/32 52.149.58.139/32 52.149.58.173/32 52.149.60.38/32 52.149.61.51/32 52.154.60.82/32 52.154.169.50/32 52.154.169.200/32 52.154.170.26/32 52.154.170.28/32 52.154.170.88/32 52.154.170.96/32 52.154.170.113/32 52.154.170.117/32 52.154.170.122/32 52.154.170.209/32 52.154.170.229/32 52.154.170.243/32 52.154.171.0/32 52.154.171.44/32 52.154.171.70/32 52.154.171.87/32 52.154.171.150/32 52.154.171.196/32 52.154.171.205/32 52.154.171.235/32 52.154.171.250/32 52.154.172.2/32 52.154.204.93/32 52.185.93.208/32 52.186.37.211/32 52.188.89.106/32 52.189.70.103/32 52.190.37.160/32 52.191.82.242/32 52.191.222.158/32 52.224.16.221/32 52.224.16.229/32 52.224.19.152/32 52.224.20.174/32 52.224.20.181/32 52.224.20.186/32 52.224.20.190/32 52.224.20.193/32 52.224.20.203/32 52.224.20.204/32 52.224.20.223/32 52.224.20.227/32 52.224.20.249/32 52.224.21.4/32 52.224.21.19/32 52.224.21.20/32 52.224.21.23/32 52.224.21.27/32 52.224.21.49/32 52.224.21.51/32 52.224.21.53/32 52.224.21.55/32 52.224.21.61/32 52.224.147.21/32 52.224.191.245/32 52.242.224.168/32 52.250.46.221/32 57.151.44.140/32 57.152.17.237/32 57.152.62.107/32 57.152.72.128/32 57.155.18.44/32 57.165.205.172/32 57.167.88.38/32 64.236.15.33/32 64.236.93.100/32 64.236.118.43/32 68.219.152.220/32 72.144.95.185/32 74.163.169.106/32 74.163.208.206/32 74.179.200.126/32 74.179.232.116/32 74.242.194.48/32 98.70.219.37/32 104.43.54.127/32 104.43.55.116/31 104.43.55.166/31 108.141.83.74/32 128.203.82.154/32 128.203.132.152/32 128.203.181.79/32 128.203.214.241/32 128.203.236.110/32 130.107.228.224/32 131.145.39.118/32 131.189.183.241/32 132.164.209.198/32 132.196.106.146/32 132.220.1.71/32 134.33.207.189/32 135.171.251.169/32 135.233.63.237/32 135.234.221.112/32 135.235.183.95/32 172.168.12.93/32 172.168.43.43/32 172.168.51.216/32 172.168.53.53/32 172.168.81.217/32 172.168.94.160/32 172.168.115.250/32 172.168.133.76/32 172.168.137.102/32 172.168.152.88/32 172.168.173.230/32 172.168.190.186/32 172.168.227.120/32 172.168.254.119/32 172.169.7.33/32 172.169.17.165/32 172.169.28.184/32 172.169.36.43/32 172.169.53.208/32 172.169.60.134/32 172.169.93.148/32 172.169.164.109/32 172.169.177.131/32 172.169.181.237/32 172.171.37.221/32 172.179.105.87/32 172.179.128.118/32 172.188.250.220/32 172.189.40.18/32 172.193.184.42/32 172.193.197.146/32 172.193.245.229/32 172.194.141.49/32 172.199.55.212/32 172.210.111.68/32 191.233.3.197/32 191.233.3.202/32 191.234.216.4/32 191.234.216.178/32 191.235.201.214/32 191.235.202.38/32 191.235.202.48/32\"],[\"meta\",27,\"31.13.24.0/21 31.13.64.0/18 45.64.40.0/22 57.141.0.0/19 57.141.32.0/22 57.144.0.0/14 66.220.144.0/20 69.63.176.0/20 69.171.224.0/19 74.119.76.0/22 103.4.96.0/22 129.134.0.0/16 147.75.208.0/20 157.240.0.0/16 163.70.128.0/17 163.77.128.0/17 173.252.64.0/18 179.60.192.0/22 185.60.216.0/22 185.89.216.0/22 204.15.20.0/22 2401:db00::/32 2620:0:1c00::/40 2a03:2880::/31 2a03:2887:ff2c::/47 2a03:83e1::/32 2a03:83e2::/31\"],[\"telegram\",14,\"91.105.192.0/23 91.108.4.0/22 91.108.8.0/21 91.108.16.0/21 91.108.56.0/22 149.154.160.0/20 185.76.151.0/24 2001:67c:4e8::/48 2001:b28:f23c::/47 2001:b28:f23f::/48 2a0a:f280::/32\"],[\"discord\",20,\"34.73.62.161/32 34.74.100.84/32 34.74.113.139/32 34.75.19.245/32 34.138.20.118/32 34.138.218.50/32 34.139.115.226/32 34.148.171.212/32 35.190.130.193/32 35.196.132.85/32 35.227.34.53/32 35.227.62.178/32 35.231.24.24/32 35.231.179.220/32 35.237.4.214/32 35.237.58.227/32 35.237.169.55/32 35.243.226.206/32 104.196.23.152/32 104.196.222.45/32\"]],\"src\":{\"googlebot\":\"https://developers.google.com/static/crawling/ipranges/common-crawlers.json\",\"google-special\":\"https://developers.google.com/static/crawling/ipranges/special-crawlers.json\",\"google-fetchers\":\"https://developers.google.com/static/crawling/ipranges/user-triggered-fetchers-google.json\",\"google-agents\":\"https://developers.google.com/static/crawling/ipranges/user-triggered-agents.json\",\"bingbot\":\"https://www.bing.com/toolbox/bingbot.json\",\"applebot\":\"https://search.developer.apple.com/applebot.json\",\"gptbot\":\"https://openai.com/gptbot.json\",\"oai-searchbot\":\"https://openai.com/searchbot.json\",\"chatgpt-user\":\"https://openai.com/chatgpt-user.json\",\"oai-adsbot\":\"https://openai.com/adsbot.json\",\"anthropic\":\"https://claude.com/crawling/bots.json\",\"perplexitybot\":\"https://www.perplexity.ai/perplexitybot.json\",\"perplexity-user\":\"https://www.perplexity.ai/perplexity-user.json\",\"duckduckbot\":\"https://duckduckgo.com/duckduckbot.json\",\"telegram\":\"https://core.telegram.org/resources/cidr.txt\",\"discord\":\"https://cdn.discordapp.com/ipranges/discord.json\"},\"dns\":[[\"googlebot.com\",\"googlebot\",\"\"],[\"google.com\",\"google-fetchers\",\"google-proxy-\"],[\"google.com\",\"google-special\",\"rate-limited-proxy-\"],[\"search.msn.com\",\"bingbot\",\"\"],[\"applebot.apple.com\",\"applebot\",\"\"],[\"web.naver.com\",\"naver\",\"\"],[\"yandex.ru\",\"yandex\",\"\"],[\"yandex.net\",\"yandex\",\"\"],[\"yandex.com\",\"yandex\",\"\"]],\"rented\":[\"amazonaws.com\",\"amazonaws.com.cn\",\"compute.internal\",\"ec2.internal\",\"googleusercontent.com\",\"1e100.net\",\"azure.com\",\"cloudapp.net\",\"linode.com\",\"linodeusercontent.com\",\"vultr.com\",\"vultrusercontent.com\",\"choopa.net\",\"digitalocean.com\",\"digitaloceanspaces.com\",\"ondigitalocean.app\",\"ovh.net\",\"ovh.com\",\"your-server.de\",\"oraclecloud.com\",\"oraclevcn.com\",\"hwclouds-dns.com\",\"myhuaweicloud.com\",\"aliyuncs.com\",\"contaboserver.net\",\"contabo.net\",\"scw.cloud\",\"online.net\",\"poneytelecom.eu\",\"softlayer.com\",\"secureserver.net\",\"hostwindsdns.com\",\"colocrossing.com\",\"kimsufi.com\",\"ovh.ca\",\"leaseweb.com\",\"leaseweb.net\",\"scaleway.com\",\"onlinehome-server.com\",\"onlinehome-server.info\",\"hetzner.com\",\"hetzner.de\",\"hetzner.cloud\",\"comcast.net\",\"rr.com\",\"verizon.net\",\"sbcglobal.net\",\"cox.net\",\"charter.com\",\"t-ipconnect.de\",\"t-dialin.net\",\"kornet.net\",\"bbtec.net\",\"hinet.net\",\"btcentralplus.com\",\"virginm.net\",\"proxad.net\",\"wanadoo.fr\",\"uk.com\",\"us.com\",\"eu.com\",\"de.com\",\"gb.net\",\"uk.net\",\"se.net\",\"br.com\",\"cn.com\",\"jpn.com\",\"sa.com\",\"za.com\",\"ru.com\",\"co.com\",\"eu.org\",\"cloudfront.net\",\"akamaitechnologies.com\",\"akamaiedge.net\",\"fastly.net\",\"cloudflare.com\",\"cloudflare.net\",\"azureedge.net\",\"duckdns.org\",\"no-ip.com\",\"no-ip.org\",\"no-ip.biz\",\"no-ip.info\",\"noip.com\",\"ddns.net\",\"dyndns.org\",\"dyndns.com\",\"dyn.com\",\"dynu.com\",\"dynu.net\",\"hopto.org\",\"zapto.org\",\"sytes.net\",\"myftp.org\",\"servehttp.com\",\"afraid.org\",\"mooo.com\",\"changeip.com\",\"ddnss.de\",\"nip.io\",\"sslip.io\",\"xip.io\",\"traefik.me\",\"ngrok.io\",\"ngrok.app\",\"ngrok-free.app\",\"trycloudflare.com\",\"loca.lt\",\"serveo.net\",\"dynv6.net\",\"freeddns.org\"],\"sld\":[\"ac\",\"co\",\"com\",\"edu\",\"gov\",\"mil\",\"net\",\"org\"],\"sldcc\":{\"ad\":\"jp vn\",\"biz\":\"az bb cy et fj gh id in ki ls mv mw my ni nr pk pl pr ss tj tr tt ua vn zm\",\"ed\":\"ao ci cr jp\",\"es\":\"kr\",\"go\":\"ci cr id it jp ke kr th tj tz ug\",\"gob\":\"ar bo cl cu do ec es gt hn mx ni pa pe pk sv ve\",\"gouv\":\"ci fr ht km ml sn\",\"gr\":\"it jp\",\"hs\":\"kr\",\"info\":\"az bb bd bj bo ec eg et fj gu ht hu in ke ki la ls ml mv nf ni nr pl pr ro sd tn tr tt tz ve vn zm\",\"int\":\"ar az bo ci cv in la lk mv mw ni pt tj ve vn\",\"kg\":\"kr\",\"lg\":\"jp ua\",\"ltd\":\"cy gi lk uk\",\"me\":\"bw eg in it ke kr so ss tz uk us\",\"ms\":\"it kr us\",\"ne\":\"jp ke kr tz ug us\",\"nhs\":\"uk\",\"nom\":\"ag co es fr io km mg nc ni pa pe pl ro tm ve za\",\"or\":\"at bi ci cr id it jp ke kr mu th tz ug us\",\"pe\":\"ca it kr\",\"plc\":\"ly uk\",\"police\":\"uk\",\"pp\":\"az se ua\",\"re\":\"it kr no\",\"sc\":\"cn ke kr ls tz ug us\",\"sch\":\"ae bd id ir jo lk ly ng qa sa ss uk zm\"}}"

type decoyKind struct {
	contentType string
	variants    []string
}

var (
	edgeDecoys map[string]string
	decoyKinds map[string]decoyKind
	// decoyWorldLists holds the lists from which an installation takes the made-up names its decoys agree on.
	decoyWorldLists [][]string
)

func init() {
	var raw struct {
		Paths map[string]string            `json:"paths"`
		Kinds map[string][]json.RawMessage `json:"kinds"`
		World [][]string                   `json:"world"`
	}
	if err := json.Unmarshal([]byte(decoySpecJSON), &raw); err != nil {
		panic("redmeshield: decoy table: " + err.Error())
	}
	edgeDecoys = raw.Paths
	decoyWorldLists = raw.World
	decoyKinds = make(map[string]decoyKind, len(raw.Kinds))
	for k, v := range raw.Kinds {
		var dk decoyKind
		_ = json.Unmarshal(v[0], &dk.contentType)
		_ = json.Unmarshal(v[1], &dk.variants)
		decoyKinds[k] = dk
	}
}

// Paths nobody who uses an application asks for, besides the exact ones in the table above: a copy of a secret file under
// another name or in another folder, a path that climbs out of the web root, a system file, the cloud metadata address.
// A request a browser assembled is left to the application (an image link on any page can make a browser ask), and so are the
// pages of a file browser or a code host, which show such files on purpose, and a published template (.env.example).
var neverShownRx = regexp.MustCompile(`^/_next/data/[^/]+/(?:[^/.][^/]*/)*[^/.][^/]*\.json$|^/(?:[^/]+/){0,3}(?:api/contents|files|edit|tree|lab|view|notebooks|raw|download|dav|webdav|vscode-remote-resource)/|^/[^/]+/[^/]+/(?:-/)?(?:raw|blob|src|browse|edit|tree|commits?)/|/-/(?:raw|blob|blame|edit|tree|commits?)/|/repos/[^/]+/[^/]+/(?:raw|media|contents|archive)/|/(?:contents|repository/files)/|/v[0-9]+/objects?/|/\.env\.(?:example|sample|dist|template)$|/\.env[a-z0-9_.-]*\.(?:[cm]?[jt]s|html?|md)$`)
var neverFiles = []struct {
	kind string
	rx   *regexp.Regexp
}{
	{"env", regexp.MustCompile(`/\.env(?:[._-][a-z0-9_.-]*)?~?$`)},
	{"git_config", regexp.MustCompile(`/\.git/?$|/\.git/(?:config|index|logs|commit_editmsg|orig_head|description|hooks)(?:/|$)|^/\.git/(?:head|objects|packed-refs|fetch_head|refs)(?:/|$)`)},
	{"ssh", regexp.MustCompile(`/\.ssh/|/id_(?:rsa|dsa|ecdsa|ed25519)$`)},
	{"aws_credentials", regexp.MustCompile(`/\.aws/`)},
	{"kube", regexp.MustCompile(`/\.kube/`)},
	{"docker", regexp.MustCompile(`/\.docker/`)},
	{"svn", regexp.MustCompile(`/\.(?:svn|hg)/`)},
	{"npmrc", regexp.MustCompile(`/\.npmrc$`)},
	{"htpasswd", regexp.MustCompile(`/\.htpasswd$`)},
	{"php", regexp.MustCompile(`/wp-config\.php(?:[._-](?:bak|backup|old|orig|save|swp|txt|new|tmp|copy|dist|[0-9]+))?~?$`)},
	{"sql", regexp.MustCompile(`^/(?:(?:backups?|sql|db|database|dumps?|old|tmp|www|public|admin|data|\.\.)/)?(?:backup|database|db|dump)\.sql(?:\.(?:gz|zip|bz2|xz|tgz|tar|7z|rar|old|bak))?$`)},
	{"sftp", regexp.MustCompile(`/(?:\.vscode/sftp|sftp-config)\.json$`)},
	{"env", regexp.MustCompile(`/\.(?:pgpass|netrc|git-credentials|bash_history)$|/\.gnupg/`)},
	// key files of cloud and AI tools
	{"env", regexp.MustCompile(`/\.config/gcloud/|/application_default_credentials\.json$|/\.composer/auth\.json$|/\.(?:s3cfg|boto)$|/\.env[0-9]{1,2}$|/\.claude/\.credentials\.json$|/\.codex/auth\.json$|^/(?:gcp|gcloud|google|aws|azure|firebase|vertex(?:-?ai)?|gemini|openai|anthropic)[-_](?:cloud[-_])?(?:credentials?|service[-_]?account|adminsdk)(?:[-_]key)?\.json$`)},
}
var neverAnywhereRx = regexp.MustCompile(`^/etc/(?:passwd|shadow)-?$|^/proc/(?:self/|[0-9]+/(?:environ|cmdline|maps)$)|^/(?:c:/)?(?:windows/)?(?:win|boot)\.ini$|^/run/secrets/|(?:169\.254\.169\.254|metadata\.google\.internal)/(?:latest|computemetadata|metadata|opc|openstack)(?:/|$)`)

// What a path that leads above the web root is after. Without one of these it is a wrong link (`/../img/a.png`), which some
// HTTP clients send as it stands.
var neverClimbRx = regexp.MustCompile(`\.\.(?:\\|%2f|%5c)|/etc/(?:passwd|shadow|group|hosts|hostname|issue|crontab)-?$|/etc/(?:nginx|apache2|ssh|mysql)/|/proc/(?:self/|(?:version|cpuinfo|[0-9]+/(?:environ|cmdline|maps))$)|/run/secrets/|(?:win|boot)\.ini$`)

// Link previews and search engines fetch whatever address somebody posted.
var neverPreviewRx = regexp.MustCompile(`(?i)(?:facebookexternalhit|slackbot|slack-imgproxy|kakaotalk-scrap|telegrambot|twitterbot|discordbot|linkedinbot|whatsapp|googlebot|bingbot|yeti/|naverbot|daum|applebot)`)

// Every pattern above needs one of these; looking for them is cheaper than running the patterns on ordinary paths.
// The first four have no dot.
var neverHints = []string{"/id_", "/etc/", "/proc/", "/run/", "/.", "..", ".sql", "wp-config", ".ini", "169.254.", "metadata.", "sftp-config", "credential", "service-account", "service_account", "serviceaccount", "adminsdk"}

var neverSep = strings.NewReplacer("\\", "/", "%2f", "/", "%5c", "/")

// climbsOut: the ".." of a path lead above the web root. A ".." that stays inside it can come from a client that joins
// URLs badly.
func climbsOut(pl string) bool {
	if !strings.Contains(pl, "..") {
		return false
	}
	depth := 0
	for _, s := range strings.Split(neverSep.Replace(pl), "/") {
		if s == ".." {
			if depth--; depth < 0 {
				return true
			}
		} else if s != "" && s != "." {
			depth++
		}
	}
	return false
}

func neverMethod(m string) bool {
	return m == "" || strings.EqualFold(m, "GET") || strings.EqualFold(m, "HEAD") || strings.EqualFold(m, "POST")
}

func neverPath(pl string) string {
	// Most paths have no dot, and then only four of the hints can stand in them.
	hint := false
	hints := neverHints
	if strings.IndexByte(pl, '.') < 0 {
		hints = neverHints[:4]
	}
	for _, h := range hints {
		if strings.Contains(pl, h) {
			hint = true
			break
		}
	}
	if !hint {
		return ""
	}
	if neverAnywhereRx.MatchString(pl) || (neverClimbRx.MatchString(pl) && climbsOut(pl)) {
		return "env"
	}
	for i := range neverFiles {
		if neverFiles[i].rx.MatchString(pl) {
			if neverShownRx.MatchString(pl) {
				return ""
			}
			return neverFiles[i].kind
		}
	}
	return ""
}

var legacyKinds = map[string]string{"git": "git_config", "aws": "aws_credentials", "backup": "env", "actuator": "actuator_env"}
var noticePrefix = map[string]string{"env": "# ", "aws_credentials": "# ", "php": "// ", "sql": "-- "}

// Default User-Agent strings of public scanning tools (the tool names themselves, plus one well-known payload
// pattern). Observed and reported by default; refusing them is opt-in (Options.ScannerUA = "block").
var scannerUAs = []string{"feroxbuster", "gobuster", "wpscan", "whatweb", "fuzz faster u fool", "nikto", "sqlmap", "nuclei", "dirbuster", "wfuzz", "masscan", "zgrab", "nmap scripting engine", "() { :;"}

// Explicit headless browser / automation User-Agent tokens. Observed by default; refusing is opt-in (Options.HeadlessUA = "block").
var headlessUAs = []string{"headlesschrome", "playwright", "puppeteer", "selenium", "phantomjs", "chromedp", "cypress", "webdriver"}

// Server-pushed rules are refused when they are generic enough to match ordinary traffic.
var benignUAs = []string{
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
}
var benignPaths = []string{
	"/", "/index.html", "/favicon.ico", "/robots.txt", "/sitemap.xml", "/manifest.json", "/api/", "/static/", "/assets/",
	"/_next/", "/public/", "/images/", "/css/", "/js/", "/health", "/healthz", "/login", "/logout", "/signup", "/auth/",
	"/oauth/", "/webhook", "/webhooks/", "/graphql", "/.well-known/", "/admin/", "/app/", "/docs/", "/v1/", "/v2/",
	// routes most applications have
	"/home", "/about", "/contact", "/pricing", "/blog/", "/search", "/products/", "/product/", "/cart", "/checkout",
	"/orders/", "/account/", "/accounts/", "/profile", "/settings", "/dashboard", "/users/", "/user/", "/register",
	"/password/", "/media/", "/uploads/", "/files/", "/download/", "/img/", "/fonts/", "/dist/", "/build/", "/v3/",
}

var (
	// Folders nearly every application serves from. A path rule inside one of them must name at least four characters
	// of what follows, so that a rule cannot cover a whole folder with one or two letters.
	benignDirs = func() []string {
		var out []string
		for _, p := range benignPaths {
			if len(p) > 1 && strings.HasSuffix(p, "/") {
				out = append(out, p)
			}
		}
		return out
	}()
	benignUAsFolded = func() []string {
		out := make([]string, len(benignUAs))
		for i, u := range benignUAs {
			out[i] = foldDigits(u)
		}
		return out
	}()
	benignPathsBare = func() map[string]bool {
		out := make(map[string]bool, len(benignPaths))
		for _, p := range benignPaths {
			if len(p) > 1 && strings.HasSuffix(p, "/") {
				p = p[:len(p)-1]
			}
			out[p] = true
		}
		return out
	}()
)

// foldDigits writes every run of digits as one "0".
func foldDigits(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	run := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= '0' && c <= '9' {
			if !run {
				b.WriteByte('0')
			}
			run = true
			continue
		}
		run = false
		b.WriteByte(c)
	}
	return b.String()
}

// underBenignDir: the path lies in one of those folders and names less than four characters beyond it (or only a
// common route).
func underBenignDir(v string) bool {
	for _, d := range benignDirs {
		if !strings.HasPrefix(v, d) {
			continue
		}
		rest := v[len(d):]
		// one level of a version or language folder (`/api/v1/`, `/docs/en/`) is still the same folder
		if i := strings.IndexByte(rest, '/'); i >= 0 && utf8.RuneCountInString(rest[:i]) <= 3 {
			rest = rest[i+1:]
		}
		rest = strings.TrimRight(rest, "/")
		// ... and so is a common route below it (`/api/login`, `/app/settings`)
		if utf8.RuneCountInString(rest) < 4 || benignPathsBare["/"+rest] {
			return true
		}
	}
	return false
}

// RuleIsTooBroad reports whether a server-pushed rule ("ua", "prefix" or "decoy") would match ordinary traffic.
func RuleIsTooBroad(kind, value string) bool {
	v := strings.ToLower(value)
	switch kind {
	case "ua":
		if len(v) < 4 || len(v) > 128 {
			return true
		}
		for _, u := range benignUAs {
			if strings.Contains(u, v) {
				return true
			}
		}
		// The same test with every run of digits folded to one: a rule that names a browser by a version number
		// (`chrome/14`) matches ordinary traffic as much as one that names the browser.
		folded := foldDigits(v)
		for _, u := range benignUAsFolded {
			if strings.Contains(u, folded) {
				return true
			}
		}
		return false
	case "prefix":
		if len(v) < 4 || len(v) > 256 || !strings.HasPrefix(v, "/") {
			return true
		}
		for _, p := range benignPaths {
			if strings.HasPrefix(p, v) {
				return true
			}
		}
		return underBenignDir(v)
	case "decoy":
		if len(v) < 2 || len(v) > 256 || !strings.HasPrefix(v, "/") {
			return true
		}
		bare := v
		if len(v) > 1 && strings.HasSuffix(v, "/") {
			bare = v[:len(v)-1]
		}
		for _, p := range benignPaths {
			if p == v {
				return true
			}
		}
		return benignPathsBare[bare] || underBenignDir(v)
	}
	return true
}

// ---- Known crawlers --------------------------------------------------------------------------------------------------
// Search engines, link-preview fetchers and AI crawlers are recognised by the address a request comes from, never by
// its User-Agent. crawlerSpecJSON (above) is a snapshot of the ranges each operator publishes: "src" says where;
// "ops" holds, per operator, its id, the number of published entries and the merged ranges; "dns" holds the
// reverse-DNS rules of the operators that document a reverse-then-forward lookup, "rented" and "sld" the domains that
// cannot be given as a crawler domain. It is rebuilt by tools/gen_crawlers.py and the same text is embedded in the
// Node.js, Python and Go engines. A request from one of
// these addresses is never refused, quarantined or answered with a decoy: the rule that matched is reported
// ("crawler_pass") and the request goes on to the application. Nothing here makes a network call unless
// RefreshCrawlerRanges is called or DNS verification is switched on.

// A published prefix is accepted only if it is a public range no broader than this (same floor in every engine).
const (
	crawlerMinV4      = 12
	crawlerMinV6      = 24
	crawlerMaxBytes   = 1024 * 1024
	crawlerMaxEntries = 5000
	crawlerDNSCache   = 4096 // addresses remembered (verified or not)
	crawlerDNSFlying  = 8    // lookups in progress at once
	crawlerDNSOK      = 24 * time.Hour
	crawlerDNSNo      = time.Hour
	crawlerDNSErr     = 5 * time.Minute

	// What an update may bring in (the same numbers in every engine). Entries are counted as written, not merged, so
	// a list with overlapping entries counts higher, never lower.
	crawlerGrow        = 3       // a list may not grow beyond this many times the one in use ...
	crawlerGrowEntries = 128     // ... but may always have this many entries,
	crawlerGrowV4      = 16384   // ... this many IPv4 addresses (a /18)
	crawlerGrowV6      = 1 << 18 // ... and this many IPv6 /64s (four /48s)
	crawlerMaxV4       = 1 << 21 // one operator: at most 2,097,152 IPv4 addresses (about 0.05% of the address space)
	crawlerMaxV6       = 1 << 40 // one operator: at most this many IPv6 /64s (a /24)
	crawlerTotalV4     = 1 << 22 // all operators together
	crawlerTotalV6     = 1 << 41
)

var (
	// CrawlerSnapshot is the date (YYYY-MM-DD) of the built-in snapshot of published crawler ranges.
	CrawlerSnapshot  string
	crawlerIDs       []string
	crawlerPublished = map[string]int{}
	crawlerSrc       = map[string]string{}
	crawlerDNSRules  [][3]string // suffix, operator id, label prefix
	crawlerBuiltin   = map[string][]string{}
	crawlerOnce      sync.Once
	crawlerDefault   *crawlerTable
	// Domains refused for AllowCrawlerDomains: names a provider hands to every customer, names anyone can register and
	// point at any address, and public suffixes (see tools/gen_crawlers.py for the reasoning; one list for all engines).
	rentedPTR   []string
	publicSLD   = map[string]bool{}
	publicSLDCC = map[string]bool{}
	dnsPrefixed []string
	v4Reserved  = [][2]uint32{{0x00000000, 0x00ffffff}, {0x0a000000, 0x0affffff}, {0x64400000, 0x647fffff}, {0x7f000000, 0x7fffffff}, {0xa9fe0000, 0xa9feffff}, {0xac100000, 0xac1fffff}, {0xc0a80000, 0xc0a8ffff}, {0xe0000000, 0xffffffff}}
	dnsHostRx   = regexp.MustCompile(`^[a-z0-9._-]+$`)
	dnsLabelRx  = regexp.MustCompile(`^[a-z0-9-]+$`)
	isoRx       = regexp.MustCompile(`^[0-9T:.Z+-]{10,35}$`)
	bitsRx      = regexp.MustCompile(`^[0-9]{1,3}$`)
)

func init() {
	var spec struct {
		Date   string            `json:"date"`
		Ops    [][]any           `json:"ops"`
		Src    map[string]string `json:"src"`
		DNS    [][]string        `json:"dns"`
		Rented []string          `json:"rented"`
		SLD    []string          `json:"sld"`
		SLDCC  map[string]string `json:"sldcc"`
	}
	if err := json.Unmarshal([]byte(crawlerSpecJSON), &spec); err != nil {
		panic("redmeshield: crawler snapshot: " + err.Error())
	}
	CrawlerSnapshot = spec.Date
	for _, row := range spec.Ops {
		id, _ := row[0].(string)
		n, _ := row[1].(float64)
		ranges, _ := row[2].(string)
		crawlerIDs = append(crawlerIDs, id)
		crawlerPublished[id] = int(n)
		crawlerBuiltin[id] = strings.Split(ranges, " ")
	}
	crawlerSrc = spec.Src
	for _, row := range spec.DNS {
		if len(row) == 3 {
			crawlerDNSRules = append(crawlerDNSRules, [3]string{row[0], row[1], row[2]})
			if row[2] != "" {
				dnsPrefixed = append(dnsPrefixed, row[0])
			}
		}
	}
	rentedPTR = spec.Rented
	for _, l := range spec.SLD {
		publicSLD[l] = true
	}
	for l, ccs := range spec.SLDCC {
		for _, cc := range strings.Fields(ccs) {
			publicSLDCC[l+"."+cc] = true
		}
	}
}

type crawlerNet struct {
	v4       bool
	lo4, hi4 uint32
	lo6, hi6 netip.Addr
	bits     int
}

// crawlerRange reads one published prefix as an inclusive address range; ok is false when it is malformed, not
// public, or too broad.
func crawlerRange(text string) (r crawlerNet, ok bool) {
	raw := strings.TrimSpace(text)
	if raw == "" || len(raw) > 49 || strings.Contains(raw, "%") {
		return r, false
	}
	host, bitsStr, hasBits := strings.Cut(raw, "/")
	a, err := netip.ParseAddr(host)
	if err != nil {
		return r, false
	}
	width := 128
	if a.Is4() {
		width = 32
	}
	bits := width
	if hasBits {
		if !bitsRx.MatchString(bitsStr) {
			return r, false
		}
		bits, _ = strconv.Atoi(bitsStr)
	}
	min := crawlerMinV6
	if a.Is4() {
		min = crawlerMinV4
	}
	if bits > width || bits < min {
		return r, false
	}
	if a.Is4() {
		b := a.As4()
		mask := ^uint32(0) << uint(32-bits)
		lo := binary.BigEndian.Uint32(b[:]) & mask
		hi := lo | ^mask
		for _, rv := range v4Reserved {
			if lo <= rv[1] && hi >= rv[0] {
				return r, false
			}
		}
		return crawlerNet{v4: true, lo4: lo, hi4: hi, bits: bits}, true
	}
	lo := netip.PrefixFrom(a, bits).Masked().Addr()
	b := lo.As16()
	if b[0]>>5 != 1 { // global unicast (2000::/3) only
		return r, false
	}
	for i := bits; i < 128; i++ {
		b[i/8] |= 1 << uint(7-i%8)
	}
	return crawlerNet{lo6: lo, hi6: netip.AddrFrom16(b), bits: bits}, true
}

// crawlerTable holds disjoint, sorted ranges with the operator each belongs to. Where two lists overlap, the range
// that starts first (then the operator listed first) names the address. Looked up by binary search.
type crawlerTable struct {
	names    []string
	lo4, hi4 []uint32
	op4      []int
	lo6, hi6 []netip.Addr
	op6      []int
	size     int
}

func buildCrawlerTable(ids []string, lists map[string][]string, skip map[string]bool) *crawlerTable {
	type row4 struct {
		lo, hi uint32
		k      int
	}
	type row6 struct {
		lo, hi netip.Addr
		k      int
	}
	t := &crawlerTable{}
	var r4 []row4
	var r6 []row6
	for _, id := range ids {
		if skip[id] {
			continue
		}
		k := len(t.names)
		t.names = append(t.names, id)
		for _, c := range lists[id] {
			if n, ok := crawlerRange(c); ok {
				if n.v4 {
					r4 = append(r4, row4{n.lo4, n.hi4, k})
				} else {
					r6 = append(r6, row6{n.lo6, n.hi6, k})
				}
			}
		}
	}
	t.size = len(r4) + len(r6)
	sort.SliceStable(r4, func(i, j int) bool {
		if r4[i].lo != r4[j].lo {
			return r4[i].lo < r4[j].lo
		}
		return r4[i].k < r4[j].k
	})
	sort.SliceStable(r6, func(i, j int) bool {
		if c := r6[i].lo.Compare(r6[j].lo); c != 0 {
			return c < 0
		}
		return r6[i].k < r6[j].k
	})
	have := false
	var last4 uint32
	for _, r := range r4 {
		if !have || r.lo > last4 {
			t.lo4, t.hi4, t.op4 = append(t.lo4, r.lo), append(t.hi4, r.hi), append(t.op4, r.k)
			last4, have = r.hi, true
		} else if r.hi > last4 {
			t.lo4, t.hi4, t.op4 = append(t.lo4, last4+1), append(t.hi4, r.hi), append(t.op4, r.k)
			last4 = r.hi
		}
	}
	have = false
	var last6 netip.Addr
	for _, r := range r6 {
		if !have || r.lo.Compare(last6) > 0 {
			t.lo6, t.hi6, t.op6 = append(t.lo6, r.lo), append(t.hi6, r.hi), append(t.op6, r.k)
			last6, have = r.hi, true
		} else if r.hi.Compare(last6) > 0 {
			t.lo6, t.hi6, t.op6 = append(t.lo6, last6.Next()), append(t.hi6, r.hi), append(t.op6, r.k)
			last6 = r.hi
		}
	}
	return t
}

func (t *crawlerTable) find(a netip.Addr) string {
	if a.Is4() {
		b := a.As4()
		n := binary.BigEndian.Uint32(b[:])
		at := sort.Search(len(t.lo4), func(i int) bool { return t.lo4[i] > n }) - 1
		if at >= 0 && n <= t.hi4[at] {
			return t.names[t.op4[at]]
		}
		return ""
	}
	at := sort.Search(len(t.lo6), func(i int) bool { return t.lo6[i].Compare(a) > 0 }) - 1
	if at >= 0 && a.Compare(t.hi6[at]) <= 0 {
		return t.names[t.op6[at]]
	}
	return ""
}

// crawlerSpace says how much address space a list covers: IPv4 addresses and IPv6 /64s (a /48 is 65,536 of them).
func crawlerSpace(list []string) (v4 uint64, v6 float64) {
	for _, c := range list {
		r, ok := crawlerRange(c)
		if !ok {
			continue
		}
		if r.v4 {
			v4 += 1 << uint(32-r.bits)
		} else {
			v6 += math.Ldexp(1, 64-r.bits)
		}
	}
	return v4, v6
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// crawlerDomainFault says why a reverse-DNS domain given in AllowCrawlerDomains cannot be used ("" when it can). d is
// lower-case, without "*." and surrounding dots.
func crawlerDomainFault(d string) string {
	labels := strings.Split(d, ".")
	tld := labels[len(labels)-1]
	if n := utf8.RuneCountInString(d); n < 4 || n > 253 || len(labels) < 2 {
		return "not a domain name (at least two labels needed)"
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' || !dnsLabelRx.MatchString(l) {
			return "not a valid domain name"
		}
	}
	if isDigits(tld) {
		return "not a valid domain name"
	}
	if len(labels) == 2 && len(tld) == 2 && (publicSLD[labels[0]] || publicSLDCC[d]) {
		return "a public suffix, shared by unrelated sites"
	}
	for _, r := range rentedPTR {
		if d == r || strings.HasSuffix(d, "."+r) {
			return "at or under " + r + ", where names go to every customer or to anyone who registers one"
		}
	}
	for _, r := range dnsPrefixed {
		if d == r || strings.HasSuffix(d, "."+r) {
			return r + " is recognised only by the host-name form its operator documents, which is built in"
		}
	}
	numeric := 0
	for _, l := range labels {
		groups := 0
		for _, g := range strings.Split(l, "-") {
			if isDigits(g) {
				groups++
			}
		}
		if groups >= 4 || (groups >= 3 && strings.HasPrefix(l, "ip-")) {
			return "a name derived from an IP address"
		}
		if isDigits(l) {
			numeric++
		} else {
			numeric = 0
		}
		if numeric >= 4 {
			return "a name derived from an IP address"
		}
	}
	return ""
}

// crawlerLabelFits reports whether host[:end] is pre followed by one or more of 0-9, a-f and "-" (an address written
// into the name).
func crawlerLabelFits(host string, end int, pre string) bool {
	if end <= len(pre) || !strings.HasPrefix(host, pre) {
		return false
	}
	for i := len(pre); i < end; i++ {
		c := host[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c == '-') {
			return false
		}
	}
	return true
}

// checkCrawlerList: anything that is not a list of valid public prefixes rejects the whole list.
func checkCrawlerList(list []string) error {
	if len(list) == 0 {
		return errors.New("empty list")
	}
	if len(list) > crawlerMaxEntries {
		return errors.New("too many entries")
	}
	for _, c := range list {
		if _, ok := crawlerRange(c); !ok {
			return errors.New("an entry is malformed, not public or too broad")
		}
	}
	return nil
}

// parseCrawlerList reads a list as an operator publishes it: {"prefixes":[{"ipv4Prefix":…}|{"ipv6Prefix":…}]} or
// one prefix per line.
func parseCrawlerList(text string) ([]string, error) {
	text = strings.TrimPrefix(text, "\xef\xbb\xbf")
	var out []string
	if strings.HasPrefix(strings.TrimLeft(text, " \t\r\n"), "{") {
		var doc map[string]json.RawMessage
		if err := json.Unmarshal([]byte(text), &doc); err != nil {
			return nil, errors.New("not JSON")
		}
		var items []json.RawMessage
		if raw, ok := doc["prefixes"]; !ok || json.Unmarshal(raw, &items) != nil || items == nil {
			return nil, errors.New("no prefixes")
		}
		for i, raw := range items {
			if i > crawlerMaxEntries {
				break
			}
			var item map[string]any
			_ = json.Unmarshal(raw, &item)
			v, ok := item["ipv4Prefix"]
			if !ok || v == nil {
				v = item["ipv6Prefix"]
			}
			c, isStr := v.(string)
			if !isStr {
				return nil, errors.New("an entry has no prefix")
			}
			out = append(out, strings.TrimSpace(c))
		}
	} else {
		for _, line := range strings.Split(text, "\n") {
			if c := strings.TrimSpace(line); c != "" && c[0] != '#' {
				out = append(out, c)
			}
		}
	}
	if err := checkCrawlerList(out); err != nil {
		return nil, err
	}
	return out, nil
}

// CrawlerOperator describes one operator of the built-in snapshot.
type CrawlerOperator struct {
	ID      string `json:"id"`
	Entries int    `json:"entries"`       // number of entries in the published list
	URL     string `json:"url,omitempty"` // where the list is published ("" = snapshot only)
}

// CrawlerOperators lists the operators in the built-in snapshot.
func CrawlerOperators() []CrawlerOperator {
	out := make([]CrawlerOperator, 0, len(crawlerIDs))
	for _, id := range crawlerIDs {
		out = append(out, CrawlerOperator{ID: id, Entries: crawlerPublished[id], URL: crawlerSrc[id]})
	}
	return out
}

// CrawlerRanges is a crawler ranges document: what FetchCrawlerRanges returns and `redme-shield crawlers update`
// writes.
type CrawlerRanges struct {
	Format  int                 `json:"format"`
	Updated string              `json:"updated"`
	Ops     map[string][]string `json:"ops"`
	Failed  map[string]string   `json:"failed,omitempty"`
}

// CrawlerReport says which operators' lists were replaced and, for the others, why the list in use was kept.
type CrawlerReport struct {
	Updated []string
	Kept    map[string]string
}

// CrawlerResolver is the part of *net.Resolver that crawler DNS verification uses.
type CrawlerResolver interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
	LookupHost(ctx context.Context, host string) ([]string, error)
}

// crawlerHTTP is replaced in tests.
var crawlerHTTP = crawlerHTTPDefault

func crawlerHTTPDefault(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return errors.New("redirects disabled")
		},
	}
}

// FetchCrawlerRanges downloads the lists the operators publish (fixed https URLs, no redirects, 1 MB and `timeout`
// per list). It never fails as a whole: an operator whose list could not be fetched or did not validate is named in
// Failed. This is the only function that contacts those hosts, and nothing calls it unless you do.
func FetchCrawlerRanges(ctx context.Context, timeout time.Duration) CrawlerRanges {
	if timeout < 500*time.Millisecond || timeout > 30*time.Second {
		timeout = 5 * time.Second
	}
	doc := CrawlerRanges{Format: 1, Ops: map[string][]string{}, Failed: map[string]string{}}
	client := crawlerHTTP(timeout)
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, id := range crawlerIDs {
		url := crawlerSrc[id]
		if url == "" {
			continue
		}
		wg.Add(1)
		go func(id, url string) {
			defer wg.Done()
			list, err := func() (list []string, err error) {
				defer func() {
					if recover() != nil {
						err = errors.New("internal error")
					}
				}()
				if !strings.HasPrefix(url, "https://") {
					return nil, errors.New("https only")
				}
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
				if err != nil {
					return nil, err
				}
				req.Header.Set("Accept", "application/json, text/plain")
				req.Header.Set("User-Agent", "redme-shield/"+SDKVersion+" (crawler range update)")
				resp, err := client.Do(req)
				if err != nil {
					return nil, errors.New("request failed")
				}
				defer resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
				}
				body, err := io.ReadAll(io.LimitReader(resp.Body, crawlerMaxBytes+1))
				if err != nil {
					return nil, errors.New("read failed")
				}
				if len(body) > crawlerMaxBytes {
					return nil, errors.New("too large")
				}
				return parseCrawlerList(string(body))
			}()
			mu.Lock()
			if err != nil {
				doc.Failed[id] = cut(err.Error(), 80)
			} else {
				doc.Ops[id] = list
			}
			mu.Unlock()
		}(id, url)
	}
	wg.Wait()
	doc.Updated = time.Now().UTC().Format("2006-01-02T15:04:05Z")
	return doc
}

type crawlerDNSEntry struct {
	id    string
	until time.Time
}

type crawlerDNSRule struct{ id, pre string }

type crawlerDNS struct {
	suffixes                                       map[string][]crawlerDNSRule
	refused                                        []string
	timeout                                        time.Duration
	resolver                                       CrawlerResolver
	mu                                             sync.Mutex
	cache                                          map[netip.Addr]crawlerDNSEntry
	flying                                         map[netip.Addr]chan struct{}
	tokens                                         float64
	refill                                         time.Time
	lookups, verified, unverified, failed, skipped int64
}

// crawlerState is the per-Shield part of the known-crawler feature.
type crawlerState struct {
	on      bool
	skip    map[string]bool
	custom  *ipSet
	table   atomic.Pointer[crawlerTable]
	dns     *crawlerDNS
	passed  atomic.Int64
	mu      sync.Mutex // guards everything below
	lists   map[string][]string
	source  string
	updated string
	byRule  map[string]int64
	byOp    map[string]int64
	seen    map[string]time.Time
}

// crawlerOf says which known crawler (if any) an address belongs to: "" or an operator id. It never waits.
// Published ranges and AllowCrawlerCIDRs are a table lookup. With DNS verification on, an address outside every
// range is known only once its lookup has finished: the lookup is started here, in the background, and until it
// answers the address is not a crawler. This runs only when a rule is about to act on a request, never for a
// request that passes.
func (s *Shield) crawlerOf(a netip.Addr, start bool) string {
	k := &s.crw
	if !k.on || !a.IsValid() {
		return ""
	}
	if k.custom != nil && k.custom.has(a) {
		return "custom"
	}
	t := k.table.Load()
	if t == nil {
		k.mu.Lock()
		if t = k.table.Load(); t == nil {
			if k.lists != nil || len(k.skip) > 0 {
				lists := k.lists
				if lists == nil {
					lists = crawlerBuiltin
				}
				t = buildCrawlerTable(crawlerIDs, lists, k.skip)
			} else {
				crawlerOnce.Do(func() { crawlerDefault = buildCrawlerTable(crawlerIDs, crawlerBuiltin, nil) })
				t = crawlerDefault
			}
			k.table.Store(t)
		}
		k.mu.Unlock()
	}
	id := t.find(a)
	d := k.dns
	if id != "" || d == nil || isProtected(a) {
		return id
	}
	d.mu.Lock()
	e, ok := d.cache[a]
	d.mu.Unlock()
	if ok && time.Now().Before(e.until) {
		return e.id
	}
	if start {
		s.crawlerDNSStart(a)
	}
	return ""
}

// CrawlerOf returns "" or the id of the known crawler this address belongs to, from what is known right now.
func (s *Shield) CrawlerOf(ip string) string {
	a, ok := parseIP(ip)
	if !ok {
		return ""
	}
	return s.crawlerOf(a, true)
}

// VerifyCrawler is like CrawlerOf, but waits for a DNS verification that is in progress (at most
// Options.CrawlerDNSTimeout).
func (s *Shield) VerifyCrawler(ip string) string {
	a, ok := parseIP(ip)
	if !ok {
		return ""
	}
	id := s.crawlerOf(a, true)
	d := s.crw.dns
	if id != "" || d == nil {
		return id
	}
	d.mu.Lock()
	job := d.flying[a]
	d.mu.Unlock()
	if job != nil {
		select {
		case <-job:
		case <-time.After(d.timeout + 50*time.Millisecond):
		}
	}
	d.mu.Lock()
	e, ok := d.cache[a]
	d.mu.Unlock()
	if ok && time.Now().Before(e.until) {
		return e.id
	}
	return ""
}

func (s *Shield) crawlerPass(id, rule, ip, pl string) {
	k := &s.crw
	k.passed.Add(1)
	now := time.Now()
	k.mu.Lock()
	k.byRule[rule]++
	k.byOp[id]++
	// Every request is counted; it is reported once per address and rule per 10 minutes. A replayed canary is
	// reported each time (within the event budget): a crawler has no reason to send one.
	tell := true
	if rule != "canary" {
		key := ip + "|" + rule
		if last, ok := k.seen[key]; ok && now.Sub(last) <= 10*time.Minute {
			tell = false
		} else {
			if len(k.seen) >= 1024 {
				k.seen = make(map[string]time.Time)
			}
			k.seen[key] = now
		}
	}
	k.mu.Unlock()
	s.mu.Lock()
	s.vis.crawler++
	if s.vis.timer == nil && !s.quiet {
		s.vis.timer = time.AfterFunc(time.Minute, s.flushSummary)
	}
	s.mu.Unlock()
	if tell {
		s.seenCrawler("crawler_pass", ip, pl, rule, id)
	}
}

// seenCrawler reports a crawler event. These have a budget of their own (10, one more every 6 s), so they cannot use
// up the budget of other detections or fill the ring of recent ones.
func (s *Shield) seenCrawler(typ, ip, path, rule, crawler string) {
	shown := ip
	if s.maskIPs && ip != "" {
		if i := strings.LastIndexByte(ip, '.'); i >= 0 && !strings.Contains(ip, ":") {
			shown = ip[:i] + ".x"
		} else if parts := strings.Split(ip, ":"); len(parts) > 3 {
			shown = strings.Join(parts[:3], ":") + "::x"
		}
	}
	now := time.Now()
	s.mu.Lock()
	v := &s.vis
	v.crTokens += now.Sub(v.crRefill).Seconds() / 6
	if v.crTokens > 10 {
		v.crTokens = 10
	}
	v.crRefill = now
	if v.crTokens < 1 {
		s.mu.Unlock()
		s.cSuppressed.Add(1)
		return
	}
	v.crTokens--
	if len(s.recent) >= 20 {
		s.recent = s.recent[1:]
	}
	path = plainPath(cut(path, 120))
	s.recent = append(s.recent, Detection{At: now.UTC().Format("2006-01-02T15:04:05Z"), Type: typ, IP: shown, Path: path, Rule: rule, Crawler: crawler})
	s.mu.Unlock()
	s.notify(Event{Type: typ, IP: shown, Path: path, Rule: rule, Crawler: crawler})
}

// crawlerDNSSuffix maps a host name to an operator id when the name lies under an accepted suffix and, where the rule
// names a form, has it ("" otherwise). A form is: exactly one label under the suffix, starting with the rule's prefix
// and followed by digits, a-f and "-" only (the address written into the name).
func (d *crawlerDNS) suffix(host string) string {
	if len(host) > 253 || !dnsHostRx.MatchString(host) {
		return ""
	}
	first := strings.IndexByte(host, '.')
	for at := first; at > 0; {
		for _, r := range d.suffixes[host[at+1:]] {
			if r.pre == "" || (at == first && crawlerLabelFits(host, at, r.pre)) {
				return r.id
			}
		}
		next := strings.IndexByte(host[at+1:], '.')
		if next < 0 {
			break
		}
		at += 1 + next
	}
	return ""
}

// crawlerDNSStart is bounded: at most crawlerDNSFlying lookups at once and about ten new ones a second. Beyond that
// the address is simply not verified now (the ordinary rules apply to it, exactly as without this feature).
func (s *Shield) crawlerDNSStart(a netip.Addr) {
	d := s.crw.dns
	now := time.Now()
	d.mu.Lock()
	if _, busy := d.flying[a]; busy {
		d.mu.Unlock()
		return
	}
	d.tokens += now.Sub(d.refill).Seconds() * 10
	if d.tokens > 20 {
		d.tokens = 20
	}
	d.refill = now
	if len(d.flying) >= crawlerDNSFlying || d.tokens < 1 {
		d.skipped++
		d.mu.Unlock()
		return
	}
	d.tokens--
	d.lookups++
	job := make(chan struct{})
	d.flying[a] = job
	d.mu.Unlock()
	go func() {
		id, sure, host := "", false, ""
		func() {
			defer func() { _ = recover() }()
			id, sure, host = s.crawlerDNSVerify(a)
		}()
		ttl := crawlerDNSErr
		d.mu.Lock()
		switch {
		case id != "":
			ttl = crawlerDNSOK
			d.verified++
		case sure:
			ttl = crawlerDNSNo
			d.unverified++
		default:
			d.failed++
		}
		delete(d.flying, a)
		if _, had := d.cache[a]; !had && len(d.cache) >= crawlerDNSCache {
			for k := range d.cache {
				delete(d.cache, k)
				break
			}
		}
		d.cache[a] = crawlerDNSEntry{id: id, until: time.Now().Add(ttl)}
		d.mu.Unlock()
		if id != "" {
			// Whatever the ordinary rules did to this address while the lookup ran is undone.
			s.unquarantineAddr(a)
			s.seenCrawler("crawler_verified", a.String(), "", cut(host, 120), id)
		}
		close(job)
	}()
}

// crawlerDNSVerify does forward-confirmed reverse DNS: the address must have a PTR name under an accepted suffix,
// and that name must resolve back to the same address. A PTR record alone proves nothing (whoever holds an address
// writes its PTR). sure is false when the answer is a timeout or a resolver error. The resolver is given a deadline;
// an answer that still arrives after it counts as a failed lookup, whatever it says.
func (s *Shield) crawlerDNSVerify(a netip.Addr) (id string, sure bool, host string) {
	d := s.crw.dns
	ctx, cancel := context.WithTimeout(context.Background(), d.timeout)
	defer cancel()
	t0 := time.Now()
	definite := func(err error) bool {
		var de *net.DNSError
		return errors.As(err, &de) && de.IsNotFound && time.Since(t0) <= d.timeout
	}
	names, err := d.resolver.LookupAddr(ctx, a.String())
	if err != nil {
		return "", definite(err), ""
	}
	tried := 0
	for i, raw := range names {
		if i >= 8 {
			break
		}
		h := strings.TrimSuffix(strings.ToLower(raw), ".")
		op := d.suffix(h)
		if op == "" {
			continue
		}
		tried++
		if tried > 2 {
			break
		}
		back, err := d.resolver.LookupHost(ctx, h)
		if err != nil {
			return "", definite(err), ""
		}
		for j, item := range back {
			if j >= 64 {
				break
			}
			if b, ok := parseIP(item); ok && b == a {
				if time.Since(t0) > d.timeout {
					return "", false, ""
				}
				return op, true, h
			}
		}
	}
	return "", time.Since(t0) <= d.timeout, ""
}

// LoadCrawlerRanges replaces the ranges of the operators named in doc. An operator's list is taken only if every
// entry validates and it is not less than half as long as the list in use; otherwise the list in use is kept and the
// reason reported.
func (s *Shield) LoadCrawlerRanges(doc CrawlerRanges, source string) CrawlerReport {
	raw := make(map[string]json.RawMessage, len(doc.Ops))
	for id, list := range doc.Ops {
		b, _ := json.Marshal(list)
		raw[id] = b
	}
	return s.loadCrawlerRanges(raw, doc.Updated, source)
}

// LoadCrawlerRangesJSON is LoadCrawlerRanges for a document that is still text (a file written by
// `redme-shield crawlers update`). An operator whose entry is not a list of strings keeps the list in use.
func (s *Shield) LoadCrawlerRangesJSON(text []byte, source string) CrawlerReport {
	var top map[string]json.RawMessage
	var ops map[string]json.RawMessage
	if json.Unmarshal(text, &top) != nil || json.Unmarshal(top["ops"], &ops) != nil || ops == nil {
		return CrawlerReport{Kept: map[string]string{"*": "not a crawler ranges document"}}
	}
	var updated string
	_ = json.Unmarshal(top["updated"], &updated)
	return s.loadCrawlerRanges(ops, updated, source)
}

func (s *Shield) loadCrawlerRanges(given map[string]json.RawMessage, when, source string) CrawlerReport {
	k := &s.crw
	rep := CrawlerReport{Kept: map[string]string{}}
	k.mu.Lock()
	defer k.mu.Unlock()
	cur := k.lists
	if cur == nil {
		cur = crawlerBuiltin
	}
	next := make(map[string][]string, len(cur))
	for id, list := range cur {
		next[id] = list
	}
	var grew []string
	for _, id := range crawlerIDs {
		raw, ok := given[id]
		if !ok {
			continue
		}
		var items []any
		var list []string
		err := json.Unmarshal(raw, &items)
		if err == nil && items == nil {
			err = errors.New("not a list")
		}
		if err == nil {
			for _, it := range items {
				c, isStr := it.(string)
				if !isStr {
					err = errors.New("not a list")
					break
				}
				list = append(list, c)
			}
		}
		if err != nil {
			rep.Kept[id] = "not a list of prefixes"
			continue
		}
		if err := checkCrawlerList(list); err != nil {
			rep.Kept[id] = err.Error()
			continue
		}
		had := crawlerPublished[id]
		if k.lists != nil {
			had = len(cur[id])
		}
		if len(list)*2 < had {
			rep.Kept[id] = fmt.Sprintf("shrank from %d to %d entries", had, len(list))
			continue
		}
		if len(list) > max(had*crawlerGrow, crawlerGrowEntries) {
			rep.Kept[id] = fmt.Sprintf("grew from %d to %d entries", had, len(list))
			continue
		}
		was4, was6 := crawlerSpace(cur[id])
		now4, now6 := crawlerSpace(list)
		var why string
		switch {
		case now4 > crawlerMaxV4:
			why = fmt.Sprintf("covers %d IPv4 addresses, more than the %d allowed for one operator", now4, uint64(crawlerMaxV4))
		case now6 > crawlerMaxV6:
			why = fmt.Sprintf("covers %d IPv6 /64s, more than the %d allowed for one operator", uint64(now6), uint64(crawlerMaxV6))
		case now4 > max(was4*crawlerGrow, crawlerGrowV4):
			why = fmt.Sprintf("covers %d IPv4 addresses, more than %d times the %d in use", now4, crawlerGrow, was4)
		case now6 > math.Max(was6*crawlerGrow, crawlerGrowV6):
			why = fmt.Sprintf("covers %d IPv6 /64s, more than %d times the %d in use", uint64(now6), crawlerGrow, uint64(was6))
		}
		if why != "" {
			rep.Kept[id] = why
			continue
		}
		if float64(now4) > float64(was4)*1.5 && now4 > crawlerGrowV4 {
			grew = append(grew, fmt.Sprintf("%s %d to %d IPv4 addresses", id, was4, now4))
		}
		for i := range list {
			list[i] = strings.TrimSpace(list[i])
		}
		next[id] = list
		rep.Updated = append(rep.Updated, id)
	}
	if len(rep.Updated) > 0 {
		var t4 uint64
		var t6 float64
		for _, l := range next {
			a4, a6 := crawlerSpace(l)
			t4 += a4
			t6 += a6
		}
		if t4 > crawlerTotalV4 || t6 > crawlerTotalV6 {
			for _, id := range rep.Updated {
				rep.Kept[id] = fmt.Sprintf("the combined ranges would cover %d IPv4 addresses and %d IPv6 /64s, more than the %d and %d allowed", t4, uint64(t6), uint64(crawlerTotalV4), uint64(crawlerTotalV6))
			}
			rep.Updated = nil
			return rep
		}
		if len(grew) > 0 {
			if len(grew) > 4 {
				grew = grew[:4]
			}
			s.logOnce("warn", "crawlers_list_grew", "Crawler ranges: a list grew by more than half ("+strings.Join(grew, "; ")+"). Check that the source is the operator's own.")
		}
		k.lists = next
		k.table.Store(nil)
		k.source = cut(source, 16)
		if isoRx.MatchString(when) {
			k.updated = when
		} else {
			k.updated = time.Now().UTC().Format("2006-01-02T15:04:05Z")
		}
	}
	return rep
}

// RefreshCrawlerRanges is opt-in: it downloads the published lists now and applies them to this Shield. Nothing
// calls it for you. A list that failed, did not validate or shrank by more than half leaves the ranges in use
// untouched.
func (s *Shield) RefreshCrawlerRanges(ctx context.Context) CrawlerReport {
	if !s.crw.on {
		return CrawlerReport{Kept: map[string]string{"*": "known crawlers are switched off"}}
	}
	doc := FetchCrawlerRanges(ctx, 5*time.Second)
	rep := s.LoadCrawlerRanges(doc, "refreshed")
	var refusedIDs []string
	for id := range rep.Kept {
		if _, failed := doc.Failed[id]; !failed {
			refusedIDs = append(refusedIDs, id)
		}
	}
	for id, why := range doc.Failed {
		rep.Kept[id] = why
	}
	if len(refusedIDs) > 0 {
		sort.Strings(refusedIDs)
		if len(refusedIDs) > 8 {
			refusedIDs = refusedIDs[:8]
		}
		s.logOnce("warn", "crawlers_update_kept", "Crawler range update: the ranges in use were kept for "+strings.Join(refusedIDs, ", ")+" ("+cut(rep.Kept[refusedIDs[0]], 100)+").")
	}
	return rep
}

// CrawlerStats is the known-crawler part of Stats.
type CrawlerStats struct {
	Enabled      bool             `json:"enabled"`
	Snapshot     string           `json:"snapshot"`
	Source       string           `json:"source"`
	Updated      string           `json:"updated"`
	Operators    []string         `json:"operators"`
	CustomRanges int              `json:"custom_ranges"`
	Passed       int64            `json:"passed"`
	ByRule       map[string]int64 `json:"by_rule"`
	ByCrawler    map[string]int64 `json:"by_crawler"`
	DNS          struct {
		Enabled    bool     `json:"enabled"`
		Suffixes   []string `json:"suffixes,omitempty"`
		Refused    []string `json:"refused,omitempty"`
		TimeoutS   float64  `json:"timeout_s,omitempty"`
		Cached     int      `json:"cached"`
		InProgress int      `json:"in_progress"`
		Lookups    int64    `json:"lookups"`
		Verified   int64    `json:"verified"`
		Unverified int64    `json:"unverified"`
		Failed     int64    `json:"failed"`
		Skipped    int64    `json:"skipped"`
	} `json:"dns"`
}

func (s *Shield) crawlerStats() CrawlerStats {
	k := &s.crw
	st := CrawlerStats{Enabled: k.on, Snapshot: CrawlerSnapshot, Passed: k.passed.Load(), ByRule: map[string]int64{}, ByCrawler: map[string]int64{}}
	for _, id := range crawlerIDs {
		if !k.skip[id] {
			st.Operators = append(st.Operators, id)
		}
	}
	if k.custom != nil {
		st.CustomRanges = k.custom.size()
	}
	k.mu.Lock()
	st.Source, st.Updated = k.source, k.updated
	for r, n := range k.byRule {
		st.ByRule[r] = n
	}
	for r, n := range k.byOp {
		st.ByCrawler[r] = n
	}
	k.mu.Unlock()
	if d := k.dns; d != nil {
		st.DNS.Enabled, st.DNS.TimeoutS = true, d.timeout.Seconds()
		for sfx, rules := range d.suffixes {
			for _, r := range rules {
				if r.pre != "" {
					st.DNS.Suffixes = append(st.DNS.Suffixes, r.pre+"*."+sfx)
				} else {
					st.DNS.Suffixes = append(st.DNS.Suffixes, sfx)
				}
			}
		}
		sort.Strings(st.DNS.Suffixes)
		st.DNS.Refused = append([]string(nil), d.refused...)
		d.mu.Lock()
		st.DNS.Cached, st.DNS.InProgress = len(d.cache), len(d.flying)
		st.DNS.Lookups, st.DNS.Verified, st.DNS.Unverified, st.DNS.Failed, st.DNS.Skipped = d.lookups, d.verified, d.unverified, d.failed, d.skipped
		d.mu.Unlock()
	}
	return st
}

// setupCrawlers reads the known-crawler options (called once from NewWithOptions).
func (s *Shield) setupCrawlers(o Options) {
	k := &s.crw
	ids := func(v []string) []string {
		var out []string
		for _, x := range v {
			if t := strings.ToLower(strings.TrimSpace(x)); t != "" && len(out) < 64 {
				out = append(out, t)
			}
		}
		return out
	}
	switch strings.ToLower(strings.TrimSpace(o.KnownCrawlers)) {
	case "off", "0", "false", "no":
	default:
		k.on = !s.Disabled
	}
	k.skip = map[string]bool{}
	for _, id := range ids(o.ExcludeCrawlers) {
		k.skip[id] = true
	}
	if custom := buildIPSet(o.AllowCrawlerCIDRs); custom.size() > 0 {
		k.custom = custom
	}
	k.source, k.updated = "builtin", CrawlerSnapshot
	k.byRule, k.byOp, k.seen = map[string]int64{}, map[string]int64{}, map[string]time.Time{}
	domains := ids(o.AllowCrawlerDomains)
	// DNS verification is opt-in: Options.CrawlerDNS / REDME_SHIELD_CRAWLER_DNS=on, or naming a domain of your own.
	suffixes := map[string][]crawlerDNSRule{} // a name under the suffix (and, with a prefix, of that form) is operator id
	addRule := func(sfx, id, pre string) {
		for _, r := range suffixes[sfx] {
			if r.id == id && r.pre == pre {
				return
			}
		}
		suffixes[sfx] = append(suffixes[sfx], crawlerDNSRule{id, pre})
	}
	for _, row := range crawlerDNSRules {
		if !k.skip[row[1]] {
			addRule(row[0], row[1], row[2])
		}
	}
	var refused []string
	named := 0
	for _, raw := range domains {
		dom := strings.TrimRight(raw, ".")
		dom = strings.TrimPrefix(dom, "*.")
		dom = strings.TrimLeft(dom, ".")
		if why := crawlerDomainFault(dom); why != "" {
			refused = append(refused, `"`+cut(raw, 60)+`" (`+why+`)`)
		} else {
			named++
			if _, ok := suffixes[dom]; !ok {
				addRule(dom, dom, "")
			}
		}
	}
	if k.on && (o.CrawlerDNS || named > 0) {
		d := &crawlerDNS{suffixes: suffixes, cache: map[netip.Addr]crawlerDNSEntry{}, flying: map[netip.Addr]chan struct{}{}, tokens: 20, refill: time.Now(), timeout: o.CrawlerDNSTimeout, resolver: o.CrawlerDNSResolver}
		if len(refused) > 8 {
			d.refused = refused[:8]
		} else {
			d.refused = refused
		}
		if d.timeout <= 0 {
			d.timeout = 300 * time.Millisecond
		}
		if d.timeout < 50*time.Millisecond {
			d.timeout = 50 * time.Millisecond
		}
		if d.timeout > 2*time.Second {
			d.timeout = 2 * time.Second
		}
		if d.resolver == nil {
			d.resolver = net.DefaultResolver
		}
		k.dns = d
	}
	if k.on && len(refused) > 0 {
		s.logOnce("warn", "crawler_domain_refused", "Configuration error in AllowCrawlerDomains: ignored "+strings.Join(refused, "; ")+". No crawler is recognised through an ignored entry. Use a domain you control, or the domain of a crawler operator that documents its host names.")
	}
	if file := strings.TrimSpace(o.CrawlersFile); k.on && file != "" {
		err := func() error {
			info, err := os.Stat(file)
			if err != nil || !info.Mode().IsRegular() || info.Size() > 2*crawlerMaxBytes {
				return errors.New("not a regular file under 2 MB")
			}
			text, err := os.ReadFile(file)
			if err != nil {
				return errors.New("unreadable")
			}
			rep := s.LoadCrawlerRangesJSON(text, "file")
			if len(rep.Updated) == 0 {
				for _, why := range rep.Kept {
					return errors.New(why)
				}
				return errors.New("no operator list in it")
			}
			if len(rep.Kept) > 0 {
				var kept []string
				for id := range rep.Kept {
					kept = append(kept, id)
				}
				sort.Strings(kept)
				if len(kept) > 8 {
					kept = kept[:8]
				}
				s.logOnce("warn", "crawlers_file_partial", "Crawler ranges file: the built-in list was kept for "+strings.Join(kept, ", ")+" ("+cut(rep.Kept[kept[0]], 80)+").")
			}
			return nil
		}()
		if err != nil {
			s.logOnce("warn", "crawlers_file", "The crawler ranges file could not be used ("+cut(err.Error(), 80)+"); the built-in snapshot of "+CrawlerSnapshot+" stays in effect.")
		}
	}
}

type listsDoc struct {
	Version         string            `json:"version"`
	IP              []string          `json:"ip"`
	CIDR            []string          `json:"cidr"`
	DynamicDecoys   map[string]string `json:"dynamic_decoys"`
	DynamicPrefixes []string          `json:"dynamic_prefixes"`
	DynamicUAs      []string          `json:"dynamic_uas"`
	ServerNotice    string            `json:"server_notice"`
	Seq             any               `json:"seq"`
	Tailored        json.RawMessage   `json:"tailored"`
}

// UnmarshalJSON reads a rules document leniently, the way the other engines do: a field that arrives in a form this
// engine does not use (an object where a list is expected, a number where text is expected) is read as empty. One
// such field must not cost the whole update.
func (d *listsDoc) UnmarshalJSON(b []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	if raw == nil {
		return errors.New("a rules document is a JSON object") // `null` is no document
	}
	text := func(k string) string {
		var s string
		_ = json.Unmarshal(raw[k], &s)
		return s
	}
	list := func(k string) []string {
		var a []any
		if len(raw[k]) == 0 || json.Unmarshal(raw[k], &a) != nil {
			return nil
		}
		out := make([]string, 0, len(a))
		for _, x := range a {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	*d = listsDoc{Version: text("version"), IP: list("ip"), CIDR: list("cidr"), DynamicPrefixes: list("dynamic_prefixes"), DynamicUAs: list("dynamic_uas"), ServerNotice: text("server_notice")}
	var m map[string]any
	if len(raw["dynamic_decoys"]) > 0 && json.Unmarshal(raw["dynamic_decoys"], &m) == nil && m != nil {
		d.DynamicDecoys = make(map[string]string, len(m))
		for k, v := range m {
			s, _ := v.(string) // a value that is not text: the usual kind of decoy, as in the other engines
			d.DynamicDecoys[k] = s
		}
	}
	if len(raw["seq"]) > 0 {
		var x any
		if json.Unmarshal(raw["seq"], &x) == nil {
			d.Seq = x
		}
	}
	d.Tailored = raw["tailored"]
	return nil
}

// ipSet answers "is this address listed" in O(1) per prefix length: exact addresses in a map, IPv4 CIDRs bucketed by
// prefix length (at most 33 map lookups however many ranges are loaded), IPv6 CIDRs in a short list.
type ipSet struct {
	exact map[netip.Addr]struct{}
	v4    map[int]map[uint32]struct{}
	v6    []netip.Prefix
	cidrs int
}

func newIPSet() *ipSet {
	return &ipSet{exact: make(map[netip.Addr]struct{}), v4: make(map[int]map[uint32]struct{})}
}

func (s *ipSet) size() int { return len(s.exact) + s.cidrs }

func (s *ipSet) add(spec string, minV4, minV6 int, skipProtected bool) bool {
	raw := strings.TrimSpace(spec)
	if raw == "" || len(raw) > 64 {
		return false
	}
	if !strings.Contains(raw, "/") {
		a, ok := parseIP(raw)
		if !ok || (skipProtected && isProtected(a)) {
			return false
		}
		s.exact[a] = struct{}{}
		return true
	}
	p, err := netip.ParsePrefix(raw)
	if err != nil {
		return false
	}
	a := p.Addr().Unmap()
	if a.Is4() != p.Addr().Is4() {
		return false
	}
	if skipProtected && isProtected(a) {
		return false
	}
	if a.Is4() {
		if p.Bits() < minV4 {
			return false
		}
		shift := 32 - p.Bits()
		b := s.v4[shift]
		if b == nil {
			b = make(map[uint32]struct{})
			s.v4[shift] = b
		}
		b4 := a.As4()
		var key uint32
		if shift < 32 {
			key = binary.BigEndian.Uint32(b4[:]) >> uint(shift)
		}
		b[key] = struct{}{}
	} else {
		if p.Bits() < minV6 {
			return false
		}
		// A range of a block list lies in global unicast space (2000::/3): nothing else is a client on the internet.
		if skipProtected && a.As16()[0]&0xe0 != 0x20 {
			return false
		}
		s.v6 = append(s.v6, p.Masked())
	}
	s.cidrs++
	return true
}

func (s *ipSet) has(a netip.Addr) bool {
	if !a.IsValid() {
		return false
	}
	if _, ok := s.exact[a]; ok {
		return true
	}
	if s.cidrs == 0 {
		return false
	}
	if a.Is4() {
		b4 := a.As4()
		n := binary.BigEndian.Uint32(b4[:])
		for shift, nets := range s.v4 {
			var key uint32
			if shift < 32 {
				key = n >> uint(shift)
			}
			if _, ok := nets[key]; ok {
				return true
			}
		}
		return false
	}
	for _, p := range s.v6 {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func buildIPSet(items []string) *ipSet {
	s := newIPSet()
	for i, it := range items {
		if i >= 4096 {
			break
		}
		s.add(it, 0, 0, false)
	}
	return s
}

type compiledLists struct {
	block          *ipSet
	tailored       tailoredLists
	dynDecoys      map[string]string
	dynPrefixes    []string
	dynUAs         []string
	serverNotice   string
	rejected       int
	rejectedRanges int
}

// Event is delivered to Options.OnEvent: detections, "crawler_pass", "crawler_verified", "cloud_degraded",
// "cloud_recovered", "cloud_paused", "lists_expired", "policy_rejected", "protected_hit" or "log".
type Event struct {
	Type    string
	Level   string
	Code    string
	Message string
	Rule    string
	IP      string
	Path    string
	Reason  string
	Crawler string // crawler_pass, crawler_verified: the operator id
	Section string // policy_rejected: the policy section that did not pass the local checks (Reason says why)
	Class   string // dlp_hit: the kind of value found (Rule is the rule, Reason what was done: detect, swap, untracked or mask)
	N       int    // dlp_hit: how many, since the last report for this rule and path
	Status  int    // dlp_hit: the status code of the response
	// maze_step, maze_rotate (follow-up pages): IP is the address, Rule the mark of the decoy link the pages were
	// reached from, N the pages it has been given so far, Status the layer (1-4), Reason "observe" when only counted.
}

// Options configures a Shield. The zero value of every field keeps the 6.0 default.
type Options struct {
	URL, KeyID, Secret string
	Mode               string // "enforce" (default) or "observe"
	MirageMode         string // "deceive" (default), "observe" or "off"
	Disabled           bool   // emergency switch: pass every request through untouched
	NoTrustProxy       bool   // ignore forwarding headers entirely
	TrustProxyHops     int    // declared number of proxies in front of the app (0 = undeclared)
	TrustedProxies     []string
	ClientIPHeader     string // e.g. "CF-Connecting-IP"; honoured only from a trusted proxy
	AllowPaths         []string
	AllowIPs           []string
	ExtraDecoys        map[string]string
	IsProtected        func(*http.Request) bool // true = never block or deceive this caller automatically
	OnEvent            func(Event)
	Logger             func(level, msg string)
	QuarantineTTL      time.Duration // default 30 min, max 24 h
	ListsMaxStale      time.Duration // default 24 h; negative = never expire
	// RequireSignedLists is kept so that code that sets it still builds. It changes nothing: a rules document without a
	// valid response signature is refused as a whole by default (see AllowUnsignedLists).
	RequireSignedLists bool
	// AllowUnsignedLists keeps the 6.4.0 behaviour: an unsigned rules document is taken (its plan and policy are still
	// ignored). Without it, a rules document without a valid response signature is refused as a whole, from the first
	// answer on, and the rules in use stay in force (also REDME_SHIELD_REQUIRE_SIGNED_LISTS set to off, 0, false or no).
	AllowUnsignedLists bool
	Policy             string // "off" ignores the plan and policy a paired rule server sends (also REDME_SHIELD_POLICY=off)
	Fleet              string // "off" ignores addresses quarantined by other servers of the workspace (also REDME_SHIELD_FLEET=off)
	Usage              string // "off" sends no request totals to the paired console (also REDME_SHIELD_USAGE=0)
	// DLP switches the response check on: "detect" counts values in text responses that match the rules of the
	// paired workspace (an API key, a private key, a database password), "swap" also replaces them with a made-up
	// value of the same length. Default "off" (also REDME_SHIELD_DLP). The rule server can lower this, never raise it.
	DLP string
	// DLPAllowPaths are path prefixes whose responses are never looked at (also REDME_SHIELD_DLP_ALLOW_PATHS).
	DLPAllowPaths []string
	// DLPEnv names the environment variables whose values are looked for as well (also REDME_SHIELD_DLP_ENV, a
	// comma-separated list of names). They are named one by one: "all of them" is not taken. A variable whose name
	// says the value is public or not a secret (a publishable or site key, an id, a name, an address) is left out.
	DLPEnv []string
	// DLPEnvSwap also replaces a value found that way when DLP is "swap" (also REDME_SHIELD_DLP_ENV_SWAP=1).
	// Without it such a value is only counted.
	DLPEnvSwap bool
	// DLPLimits lowers or raises what looking at one response may cost, each cut to a fixed maximum: "budget_us" 10000
	// (processor time, microseconds), "max_scan" 4194304 (bytes looked at). Defaults: 2000, 1048576 (also
	// REDME_SHIELD_DLP_BUDGET_US and REDME_SHIELD_DLP_MAX_SCAN). The rule server can lower these, never raise them;
	// past a limit the rest of the response is passed on as it is.
	DLPLimits map[string]int
	// DLPContentTypes are more kinds of content that the rule server may ask to have looked at, as Content-Type
	// prefixes (also REDME_SHIELD_DLP_CONTENT_TYPES). Without it only text, JSON, XML and YAML kinds are.
	DLPContentTypes []string
	// DLPKeepCaching: do not add "Cache-Control: private, no-store" to a response in which a value was replaced.
	DLPKeepCaching bool
	// Maze switches the follow-up pages on: with "on", a decoy carries a signed link, and a quarantined address that
	// follows it is answered with further made-up pages instead of the plain refusal, so a client that keeps
	// following them spends more requests and time. "observe" only counts the requests that would have been
	// answered. Default "off" (also REDME_SHIELD_MAZE). Needs a paired rule server that sends the page descriptions;
	// it can lower this setting, never raise it. Only requests that reach this server are answered.
	Maze string
	// MazeLimits lowers or raises single limits of the follow-up pages, each cut to a fixed maximum: "conc" 64 (slow
	// downloads at once), "per_ip_min" 120, "global_min" 6000, "max_bytes" 262144, "drip_ms" 60000, "drip_bps" 2048,
	// "session_reqs" 2000. Defaults: 8, 30, 600, 65536, 20000, 512, 400. Over a limit the answer is the ordinary refusal.
	MazeLimits map[string]int
	// Chain "off": do not report which address a returned canary had been given to (as a keyed mark, never the
	// address), nor the call-back host named in an attack request (also REDME_SHIELD_CHAIN=off). Both are reported
	// only when the paired workspace has the feature.
	Chain string
	// Tailored "off": do not read the paths the rule server tailors to this workspace (the key `tailored` of the
	// rules document) and do not announce that this engine understands them (also REDME_SHIELD_TAILORED=off).
	Tailored       string
	TestToken      string
	BypassToken    string // requests carrying X-Redme-Shield-Bypass (16+ chars or 5m HMAC v1.<ts>.<hmac>) are exempt from HeadlessUA only (also REDME_SHIELD_BYPASS_TOKEN)
	TelemetryPaths string // "words" (default) or "shape": telemetry never carries path words
	// Seed is the installation secret (also REDME_SHIELD_SEED, 16+ characters). Canary prefix and key derive from it,
	// so every worker and instance recognises the same canaries and they survive restarts. Never logged or reported.
	Seed               string
	DecoyNotice        string // optional comment line in decoy bodies whose format allows one (default: none)
	BlockStatus        int    // refusal status (default 403)
	BlockContentType   string // refusal content type (default text/plain; charset=utf-8)
	BlockBody          string // refusal body (default "Forbidden\n")
	NeverPaths         string // "on" (default: paths nobody asks an application for are handled like a decoy path) or "off"
	ScannerUA          string // "observe" (default: report only), "block" or "off"
	HeadlessUA         string // explicit headless browser UAs: "observe" (default), "block" or "off" (also REDME_SHIELD_HEADLESS_UA)
	Burst              string // 404/401 bursts per address: "observe" (default), "quarantine" or "off"
	BurstThreshold     int    // 404/401 answers per address per minute that count as a burst (default 120)
	QuarantineScope    string // "ip" (default) or "ip+ua"
	QuarantineEscalate bool   // first offence 2 min, second 10 min, then QuarantineTTL
	QuarantineWiden    string // an IPv6 client that holds more than a /64: "56" (default) also quarantines its /56 after 8 /64s, "48" its /48 after 64 as well, "off" neither (also REDME_SHIELD_QUARANTINE_WIDEN)
	MaskIPs            bool   // mask the last part of addresses in events, Stats().Recent and the summary line
	// Known crawlers (search engines, link previews, AI crawlers) are recognised by source address only — a
	// User-Agent or a forwarded claim never counts. Default: a request from a published crawler range is never
	// refused, quarantined or answered with a decoy; the matched rule is reported as "crawler_pass".
	KnownCrawlers       string          // "off" (also REDME_SHIELD_CRAWLERS=off) switches the feature off
	ExcludeCrawlers     []string        // operator ids (see CrawlerOperators, plus naver and yandex) that get no special treatment; also switches off that operator's reverse-DNS rule
	AllowCrawlerCIDRs   []string        // extra IPs / CIDRs treated as a known crawler (reported as crawler "custom")
	CrawlerDNS          bool            // opt-in: recognise crawlers without published ranges by forward-confirmed reverse DNS
	AllowCrawlerDomains []string        // extra reverse-DNS suffixes to accept, e.g. "example-bot.com" (switches CrawlerDNS on)
	CrawlerDNSTimeout   time.Duration   // time allowed for one verification (default 300 ms, 50 ms – 2 s)
	CrawlerDNSResolver  CrawlerResolver // default: net.DefaultResolver
	CrawlersFile        string          // a crawler ranges document on disk, read once at start
}

type decision struct {
	code int
	ct   string
	body []byte
	hdr  [][2]string
	drip *mazeDrip // a slow download: the middleware writes it piece by piece
	// watch: the request passes, and its path is one the rule server asked to look at (the path as the server wrote
	// it); cv: the request differed from it in letter case.
	watch string
	cv    bool
}

type burstState struct {
	t    time.Time
	n    int
	told bool
	tool int  // of n: the requests no browser assembled; only these lead to a quarantine
	held bool // the quarantine for this minute was asked for
}

type visState struct {
	qn, decoy, canary, seen, scanner, scannerReq, burst, refused int
	quarantined                                                  []string
	tokens                                                       float64
	refill                                                       time.Time
	// canary_trip and quarantine each have a small budget of their own (10, one more every 6 s), so a flood of
	// cheaper events cannot keep them from the operator.
	cTokens, qTokens float64
	cRefill, qRefill time.Time
	timer            *time.Timer
	crawler          int // requests from known crawler addresses that matched a rule and were let through
	crTokens         float64
	crRefill         time.Time
}

// Detection is one entry of Stats().Recent.
type Detection struct {
	At   string `json:"at"`
	Type string `json:"type"`
	IP   string `json:"ip"`
	Path string `json:"path"`
	Rule string `json:"rule"`
	// Crawler is set for crawler_pass and crawler_verified.
	Crawler string `json:"crawler,omitempty"`
}

type eventItem struct {
	kind   string
	ip     string
	path   string
	ua     string
	rule   string
	narrow int8           // decoy and canary hits: 1 = the quarantine names the address alone, 2 = it was narrowed
	trap   string         // canary hits: "dlp" when the canary is one that replaced a value in a response
	detail map[string]any // when set, sent as it is
	extra  map[string]any // added to the detail: the mark of the address a canary was given to, a call-back host
}

type cloudState struct {
	mu          sync.Mutex
	state       string
	fails       int
	pausedUntil time.Time
	lastOK      time.Time
	listsOK     time.Time
	expired     bool
	nextRefresh time.Time
	signed      bool
	skewS       int64
	skewKnown   bool
	signedAt    time.Time     // when the rule server last gave a signed answer (a document, or a "not modified")
	recheck     time.Duration // without a signed answer for this long, the whole document is asked for again
}

// newRecheck: 45 to 75 minutes, so that the processes of one installation do not all ask at the same moment.
func newRecheck() time.Duration {
	return time.Duration((45 + mrand.Float64()*30) * float64(time.Minute))
}

// etagRx: what is sent back to the rule server as the version of the rules in use.
var etagRx = regexp.MustCompile(`^[\x21-\x7e]{1,128}$`)

type Shield struct {
	Base           string
	KeyID          string
	Mode           string
	MirageMode     string
	TrustProxy     bool
	TrustProxyHops int
	Disabled       bool
	cloudEnabled   bool
	secret         string
	client         *http.Client
	events         chan eventItem
	sbomSentAt     atomic.Int64
	sbomEnabled    bool

	explicitHops      bool
	trustedProxies    *ipSet
	trustPrivatePeers bool
	clientIPHeader    string
	allowPaths        []string
	allowIPs          *ipSet
	extraDecoys       map[string]string
	isProtectedFn     func(*http.Request) bool
	onEvent           func(Event)
	logger            func(level, msg string)
	quiet             bool
	quarantineTTL     time.Duration
	listsMaxStale     time.Duration
	requireSigned     bool // a rules document without a valid response signature is refused as a whole
	testDigest        []byte
	bypassDigest      []byte
	started           time.Time

	mu           sync.RWMutex
	lists        compiledLists
	quarantine   map[netip.Addr]time.Time
	scopedQ      map[[2]netip.Addr]time.Time
	qSub         map[netip.Prefix]int
	qSub56       map[netip.Prefix]int       // live /64 quarantines per IPv6 /56
	qWide        map[netip.Prefix]time.Time // a whole /56 or /48 that is quarantined (see quarantineKey)
	qWideEnd     time.Time                  // no wide quarantine runs past this moment
	qWideLog     time.Time
	qSwept       time.Time
	etag         string
	warned       map[string]bool
	proxySeen    map[netip.Addr]map[netip.Addr]struct{}
	evSeen       map[string]time.Time
	evTokens     float64
	evRefill     time.Time
	topPaths     map[string]int64
	byRule       map[string]int64
	wouldByRule  map[string]int64
	samples      [512]float64
	sampleN      int
	cloud        cloudState
	cRequests    atomic.Int64
	cPassed      atomic.Int64
	cBlocked     atomic.Int64
	cDeceived    atomic.Int64
	cWould       atomic.Int64
	cLikelyLegit atomic.Int64
	cProtected   atomic.Int64
	cAllowlisted atomic.Int64
	cTests       atomic.Int64
	cDropped     atomic.Int64
	obsSingle    atomic.Int64
	obsChain     atomic.Int64
	obsFirst     atomic.Int64
	obsDistinctN atomic.Int64
	obsCDN       atomic.Bool
	obsDone      atomic.Bool
	obsDistinct  map[netip.Addr]struct{}
	pathWords    bool

	worldOnce sync.Once
	world     decoyWorld

	tailoredOn       bool
	tailoredObserved atomic.Int64
	tailoredDropped  atomic.Int64
	watchMu          sync.Mutex
	watchLines       map[string]*watchLine
	watchOrder       []string

	ck           []byte
	pfx          string
	seeded       bool
	issued       map[string]string
	forbidden    decision
	decoyNotice  string
	scannerUA    string
	headlessUA   string
	neverOff     bool
	burstMode    string
	burstLimit   int
	uaScope      bool
	escalate     bool
	maskIPs      bool
	widen56      bool // a /56 is quarantined as a whole after quarantineWide56After of its /64s (QuarantineWiden "56" or "48")
	widen48      bool // so is a /48 after quarantinePerSubnet of its /64s (QuarantineWiden "48")
	uaQ          map[string]time.Time
	scannerSeen  map[string]time.Time
	headlessSeen map[string]time.Time
	uaSig        sync.Map
	uaSigN       atomic.Int64
	hlSig        sync.Map
	hlSigN       atomic.Int64
	pfxU         string
	strikes      map[netip.Addr]int
	bursts       map[netip.Addr]*burstState
	recent       []Detection
	vis          visState
	cScannerUA   atomic.Int64
	cHeadlessUA  atomic.Int64
	cCanarySeen  atomic.Int64
	cViaBrowser  atomic.Int64
	cBursts      atomic.Int64
	cSuppressed  atomic.Int64
	crw          crawlerState

	dlpOn          bool
	dlpLocal       string // the local setting: "off", "detect" or "swap"
	dlpAllow       []string
	dlpEnvAll      bool
	dlpEnvSwap     bool
	dlpLimitsLocal map[string]int64
	dlpCTMay       []string
	dlpKeepCaching bool
	dlpVault       *dlpVault
	dlpKeyOnce     sync.Once
	dlpKey         []byte
	dlp            atomic.Pointer[dlpEngine] // the policy in force (nil = the check is off)
	dlpN           dlpCounters

	mazeOn          bool
	mazeLocal       string // the local setting: "off", "observe" or "on"
	mazeLimitsLocal map[string]int64
	maze            atomic.Pointer[mazeState] // the policy in force (nil = no follow-up pages)
	mz              mazeCounters
	mzClock         func() time.Duration // monotonic
	mzWall          func() int64         // Unix seconds
	mzSleep         func(context.Context, time.Duration) bool
	mzStack         string
	chainOn         bool
	chain           atomic.Pointer[chainState] // the policy in force (nil = nothing of it is reported)
	cCallbacks      atomic.Int64

	fleetOn   bool
	fleet     map[netip.Addr]time.Time // guarded by mu
	cFleet    atomic.Int64
	cFleetWin atomic.Int64
	cSkipped  atomic.Int64
	caps      string
	pol       policyState
	use       usageState
	signup    signupState // what SignupRisk remembers
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func envFlag(name string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "1", "true", "on", "yes":
		return true
	}
	return false
}

func envList(name string) []string {
	var out []string
	for _, p := range strings.Split(os.Getenv(name), ",") {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func optionsFromEnv(url, keyID, secret string) Options {
	o := Options{URL: url, KeyID: keyID, Secret: secret}
	o.Mode = strings.ToLower(strings.TrimSpace(os.Getenv("REDME_SHIELD_MODE")))
	o.MirageMode = strings.ToLower(strings.TrimSpace(os.Getenv("REDME_SHIELD_MIRAGE")))
	if hv, err := strconv.Atoi(strings.TrimSpace(os.Getenv("REDME_SHIELD_TRUST_PROXY_HOPS"))); err == nil && hv >= 1 {
		o.TrustProxyHops = hv
	}
	o.TrustedProxies = envList("REDME_SHIELD_TRUSTED_PROXIES")
	o.ClientIPHeader = os.Getenv("REDME_SHIELD_CLIENT_IP_HEADER")
	o.AllowPaths = envList("REDME_SHIELD_ALLOW_PATHS")
	o.AllowIPs = envList("REDME_SHIELD_ALLOW_IPS")
	o.Policy = os.Getenv("REDME_SHIELD_POLICY")
	o.Fleet = os.Getenv("REDME_SHIELD_FLEET")
	o.Usage = os.Getenv("REDME_SHIELD_USAGE")
	o.DLP = os.Getenv("REDME_SHIELD_DLP")
	o.DLPAllowPaths = envList("REDME_SHIELD_DLP_ALLOW_PATHS")
	o.DLPEnv = envList("REDME_SHIELD_DLP_ENV")
	o.DLPEnvSwap = envFlag("REDME_SHIELD_DLP_ENV_SWAP")
	for name, env := range map[string]string{"budget_us": "REDME_SHIELD_DLP_BUDGET_US", "max_scan": "REDME_SHIELD_DLP_MAX_SCAN"} {
		if v := strings.TrimSpace(os.Getenv(env)); v != "" && len(v) <= 12 {
			if n, err := strconv.Atoi(v); err == nil && n >= 0 {
				if o.DLPLimits == nil {
					o.DLPLimits = map[string]int{}
				}
				o.DLPLimits[name] = n
			}
		}
	}
	o.DLPContentTypes = envList("REDME_SHIELD_DLP_CONTENT_TYPES")
	o.Maze = os.Getenv("REDME_SHIELD_MAZE")
	o.Chain = os.Getenv("REDME_SHIELD_CHAIN")
	o.Tailored = os.Getenv("REDME_SHIELD_TAILORED")
	o.TestToken = os.Getenv("REDME_SHIELD_TEST_TOKEN")
	o.BypassToken = os.Getenv("REDME_SHIELD_BYPASS_TOKEN")
	o.TelemetryPaths = os.Getenv("REDME_SHIELD_TELEMETRY_PATHS")
	o.Seed = os.Getenv("REDME_SHIELD_SEED")
	o.DecoyNotice = os.Getenv("REDME_SHIELD_DECOY_NOTICE")
	o.ScannerUA = os.Getenv("REDME_SHIELD_SCANNER_UA")
	o.HeadlessUA = os.Getenv("REDME_SHIELD_HEADLESS_UA")
	o.Burst = os.Getenv("REDME_SHIELD_BURST")
	o.NeverPaths = os.Getenv("REDME_SHIELD_NEVER_PATHS")
	o.QuarantineScope = os.Getenv("REDME_SHIELD_QUARANTINE_SCOPE")
	o.QuarantineEscalate = envFlag("REDME_SHIELD_QUARANTINE_ESCALATE")
	o.QuarantineWiden = os.Getenv("REDME_SHIELD_QUARANTINE_WIDEN")
	o.MaskIPs = envFlag("REDME_SHIELD_MASK_IPS")
	o.KnownCrawlers = os.Getenv("REDME_SHIELD_CRAWLERS")
	o.ExcludeCrawlers = envList("REDME_SHIELD_CRAWLERS_EXCLUDE")
	o.AllowCrawlerCIDRs = envList("REDME_SHIELD_CRAWLER_CIDRS")
	o.CrawlerDNS = envFlag("REDME_SHIELD_CRAWLER_DNS")
	o.AllowCrawlerDomains = envList("REDME_SHIELD_CRAWLER_DOMAINS")
	o.CrawlersFile = os.Getenv("REDME_SHIELD_CRAWLERS_FILE")
	if ms, err := strconv.ParseInt(strings.TrimSpace(os.Getenv("REDME_SHIELD_LISTS_MAX_STALE_MS")), 10, 64); err == nil {
		if ms <= 0 {
			o.ListsMaxStale = -1
		} else {
			o.ListsMaxStale = time.Duration(ms) * time.Millisecond
		}
	}
	return o
}

// FromEnv builds a Shield from REDME_SHIELD_* environment variables.
func FromEnv() *Shield {
	return New(
		firstNonEmpty(os.Getenv("REDME_SHIELD_URL"), "https://redme.ai"),
		os.Getenv("REDME_SHIELD_KEY_ID"),
		os.Getenv("REDME_SHIELD_SECRET"),
	)
}

// New keeps the 6.0 constructor. Optional settings are read from REDME_SHIELD_* environment variables.
func New(url, keyID, secret string) *Shield {
	return NewWithOptions(optionsFromEnv(url, keyID, secret))
}

// NewWithOptions builds a Shield from explicit options (environment variables are not consulted, except the
// REDME_SHIELD_DISABLED emergency switch, REDME_SHIELD_QUIET and REDME_SHIELD_SBOM).
func NewWithOptions(o Options) *Shield {
	secret := strings.TrimSpace(o.Secret)
	hops := 1
	if o.TrustProxyHops >= 1 {
		hops = o.TrustProxyHops
		if hops > 16 {
			hops = 16
		}
	}
	mode := "enforce"
	if o.Mode == "observe" {
		mode = "observe"
	}
	mirage := "deceive"
	if o.MirageMode == "off" || o.MirageMode == "observe" {
		mirage = o.MirageMode
	}
	ttl := o.QuarantineTTL
	if ttl <= 0 {
		ttl = 30 * time.Minute
	}
	if ttl < 10*time.Second {
		ttl = 10 * time.Second
	}
	if ttl > 24*time.Hour {
		ttl = 24 * time.Hour
	}
	stale := o.ListsMaxStale
	if stale == 0 {
		stale = 24 * time.Hour
	}
	sbomRaw := strings.ToLower(strings.TrimSpace(os.Getenv("REDME_SHIELD_SBOM")))
	signedRaw := strings.ToLower(strings.TrimSpace(os.Getenv("REDME_SHIELD_REQUIRE_SIGNED_LISTS")))
	// Signed rules documents are the default; only the operator switches that off.
	requireSigned := !(o.AllowUnsignedLists || signedRaw == "off" || signedRaw == "0" || signedRaw == "false" || signedRaw == "no")
	disabled := o.Disabled || envFlag("REDME_SHIELD_DISABLED")
	sh := &Shield{
		Base:           strings.TrimRight(firstNonEmpty(o.URL, "https://redme.ai"), "/"),
		KeyID:          strings.TrimSpace(o.KeyID),
		Mode:           mode,
		MirageMode:     mirage,
		TrustProxy:     !o.NoTrustProxy,
		TrustProxyHops: hops,
		Disabled:       disabled,
		secret:         secret,
		cloudEnabled:   strings.TrimSpace(o.KeyID) != "" && secret != "" && !disabled,
		quarantine:     make(map[netip.Addr]time.Time),
		scopedQ:        make(map[[2]netip.Addr]time.Time),
		qSub:           make(map[netip.Prefix]int),
		qSub56:         make(map[netip.Prefix]int),
		qWide:          make(map[netip.Prefix]time.Time),
		lists:          compile(listsDoc{}, false),
		events:         make(chan eventItem, 256),
		sbomEnabled:    sbomRaw != "0" && sbomRaw != "off" && sbomRaw != "false" && sbomRaw != "no",
		explicitHops:   o.TrustProxyHops >= 1,
		clientIPHeader: http.CanonicalHeaderKey(strings.TrimSpace(o.ClientIPHeader)),
		allowIPs:       buildIPSet(o.AllowIPs),
		extraDecoys:    make(map[string]string),
		isProtectedFn:  o.IsProtected,
		onEvent:        o.OnEvent,
		logger:         o.Logger,
		quiet:          envFlag("REDME_SHIELD_QUIET"),
		quarantineTTL:  ttl,
		listsMaxStale:  stale,
		requireSigned:  requireSigned,
		started:        time.Now(),
		warned:         make(map[string]bool),
		proxySeen:      make(map[netip.Addr]map[netip.Addr]struct{}),
		evSeen:         make(map[string]time.Time),
		evTokens:       20,
		evRefill:       time.Now(),
		topPaths:       make(map[string]int64),
		byRule:         make(map[string]int64),
		wouldByRule:    make(map[string]int64),
		client: &http.Client{
			Timeout: 3 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return errors.New("redirects disabled")
			},
		},
	}
	sh.cloud.state = "off"
	if sh.cloudEnabled {
		sh.cloud.state = "starting"
	}
	sh.cloud.recheck = newRecheck()
	sh.trustPrivatePeers = true
	if len(o.TrustedProxies) > 0 {
		sh.trustPrivatePeers = false
		var cidrs []string
		for _, p := range o.TrustedProxies {
			if p == "private" || p == "loopback" {
				sh.trustPrivatePeers = true
			} else {
				cidrs = append(cidrs, p)
			}
		}
		sh.trustedProxies = buildIPSet(cidrs)
	}
	for i, p := range o.AllowPaths {
		if i < 64 && strings.HasPrefix(p, "/") {
			sh.allowPaths = append(sh.allowPaths, strings.ToLower(p))
		}
	}
	for k, v := range o.ExtraDecoys {
		if strings.HasPrefix(k, "/") {
			sh.extraDecoys[strings.ToLower(k)] = v
		}
	}
	if len(o.TestToken) >= 16 {
		d := sha256.Sum256([]byte(o.TestToken))
		sh.testDigest = d[:]
	}
	if bt := strings.TrimSpace(o.BypassToken); len(bt) >= 16 {
		d := sha256.Sum256([]byte(bt))
		sh.bypassDigest = d[:]
	}
	sh.pathWords = strings.ToLower(strings.TrimSpace(o.TelemetryPaths)) != "shape"
	// Canary key. With a seed (or a pairing secret) every process of the installation derives the same key, so a
	// canary handed out by one worker is recognised by all of them and after a restart. Without either, the key is
	// random per process. The seed itself is never logged, reported or exposed through Stats().
	seed := strings.TrimSpace(o.Seed)
	sh.seeded = len(seed) >= 16
	keyBase := secret
	if sh.seeded {
		keyBase = seed
	}
	if keyBase != "" {
		m := hmac.New(sha256.New, []byte(keyBase))
		m.Write([]byte("redme-shield/v1/canary"))
		sh.ck = m.Sum(nil)
	} else {
		sh.ck = make([]byte, 32)
		_, _ = rand.Read(sh.ck)
	}
	{
		m := hmac.New(sha256.New, sh.ck)
		m.Write([]byte("prefix"))
		b := m.Sum(nil)
		const az, an = "abcdefghijklmnopqrstuvwxyz", "abcdefghijklmnopqrstuvwxyz0123456789"
		sh.pfx = string([]byte{az[int(b[0])%26], an[int(b[1])%36], an[int(b[2])%36], an[int(b[3])%36]})
		sh.pfxU = sh.pfx + "_"
	}
	sh.issued = make(map[string]string)
	sh.uaQ = make(map[string]time.Time)
	sh.scannerSeen = make(map[string]time.Time)
	sh.headlessSeen = make(map[string]time.Time)
	sh.strikes = make(map[netip.Addr]int)
	sh.bursts = make(map[netip.Addr]*burstState)
	sh.vis.tokens, sh.vis.refill = 30, time.Now()
	sh.vis.cTokens, sh.vis.cRefill, sh.vis.qTokens, sh.vis.qRefill = 10, time.Now(), 10, time.Now()
	sh.vis.crTokens, sh.vis.crRefill = 10, time.Now()
	sh.setupCrawlers(o)
	sh.forbidden = decision{code: http.StatusForbidden, ct: "text/plain; charset=utf-8", body: []byte("Forbidden\n"), hdr: [][2]string{{"Cache-Control", "private, no-store"}, {"X-Content-Type-Options", "nosniff"}}}
	if o.BlockStatus >= 400 && o.BlockStatus <= 599 {
		sh.forbidden.code = o.BlockStatus
	}
	if o.BlockContentType != "" {
		sh.forbidden.ct = cut(o.BlockContentType, 120)
	}
	if o.BlockBody != "" {
		sh.forbidden.body = []byte(cut(o.BlockBody, 65536))
	}
	sh.decoyNotice = printable(o.DecoyNotice, 200)
	pick := func(v string, allowed []string, dflt string) string {
		v = strings.ToLower(strings.TrimSpace(v))
		for _, a := range allowed {
			if v == a {
				return v
			}
		}
		return dflt
	}
	sh.scannerUA = pick(o.ScannerUA, []string{"off", "observe", "block"}, "observe")
	sh.headlessUA = pick(o.HeadlessUA, []string{"off", "observe", "block"}, "observe")
	sh.neverOff = pick(o.NeverPaths, []string{"off", "on"}, "on") == "off"
	sh.burstMode = pick(o.Burst, []string{"off", "observe", "quarantine"}, "observe")
	sh.burstLimit = o.BurstThreshold
	if sh.burstLimit < 10 {
		sh.burstLimit = 120
	}
	sh.uaScope = pick(o.QuarantineScope, []string{"ip", "ip+ua"}, "ip") == "ip+ua"
	sh.escalate, sh.maskIPs = o.QuarantineEscalate, o.MaskIPs
	switch w := strings.ToLower(strings.TrimSpace(o.QuarantineWiden)); w {
	case "", "56":
		sh.widen56 = true
	case "48":
		sh.widen56, sh.widen48 = true, true
	case "off":
	default:
		sh.widen56 = true
		sh.logOnce("warn", "bad_quarantine_widen", fmt.Sprintf("Unknown QuarantineWiden %q (expected \"48\", \"56\" or \"off\"); using \"56\".", printable(o.QuarantineWiden, 20)))
	}
	if seed != "" && !sh.seeded {
		sh.logOnce("warn", "seed_short", "REDME_SHIELD_SEED is shorter than 16 characters and was ignored.")
	}
	if !sh.seeded && secret == "" && !disabled {
		sh.logOnce("warn", "no_seed", "REDME_SHIELD_SEED is not set: canary tokens are tied to this process, so a token handed out by one worker or before a restart is not recognised by another. Run `npx redme-shield init` (it writes a seed to .env) or set REDME_SHIELD_SEED to a random string of 32+ characters, the same for every instance.")
	}
	// Settings that are only safe when the origin cannot be reached except through the declared proxy: say so once at
	// start, also when they were given in code (doctor only sees environment variables).
	if sh.clientIPHeader != "" && (sh.trustedProxies == nil || sh.trustedProxies.size() == 0) {
		sh.logOnce("warn", "header_no_ranges", "ClientIPHeader="+sh.clientIPHeader+" is set without proxy ranges in TrustedProxies: the header is accepted from any private-address peer. This is safe only if your proxy overwrites that header and nothing else can reach the app; otherwise whoever reaches the proxy can name any address as the client. Declare the proxy/CDN ranges in TrustedProxies.")
	}
	if sh.trustedProxies == nil && hops >= 2 {
		sh.logOnce("warn", "hops_multi", fmt.Sprintf("TrustProxyHops=%d assumes every request passed all %d proxies. Anyone who can connect to the last proxy directly can forge the client address (and get a third party quarantined). Let only your CDN reach the origin, or declare its ranges in TrustedProxies instead.", hops, hops))
	}
	if o.Mode != "" && o.Mode != "observe" && o.Mode != "enforce" {
		sh.logOnce("warn", "bad_mode", fmt.Sprintf("Unknown mode %q (expected \"observe\" or \"enforce\"); running in enforce mode.", cut(o.Mode, 20)))
	}
	if disabled {
		sh.logOnce("warn", "disabled", "REDME_SHIELD_DISABLED is set: every request passes through untouched.")
	}
	sh.policyInit(o)
	if sh.cloudEnabled {
		go sh.refreshLoop()
		go sh.eventLoop()
	}
	return sh
}

func (s *Shield) notify(e Event) {
	if s.onEvent == nil {
		return
	}
	defer func() { _ = recover() }()
	s.onEvent(e)
}

func (s *Shield) logOnce(level, code, msg string) {
	s.mu.Lock()
	if s.warned[code] {
		s.mu.Unlock()
		return
	}
	s.warned[code] = true
	s.mu.Unlock()
	s.emitLog(level, code, msg)
}

// emitLog tells a log line to OnEvent and writes it, without any rule about how often.
func (s *Shield) emitLog(level, code, msg string) {
	s.notify(Event{Type: "log", Level: level, Code: code, Message: msg})
	if s.quiet {
		return
	}
	defer func() { _ = recover() }()
	if s.logger != nil {
		s.logger(level, "[redme-shield] "+msg)
	} else {
		fmt.Fprintln(os.Stderr, "[redme-shield] "+msg)
	}
}

func (s *Shield) unwarn(codes ...string) {
	s.mu.Lock()
	for _, c := range codes {
		delete(s.warned, c)
	}
	s.mu.Unlock()
}

func parseIP(raw string) (netip.Addr, bool) {
	if len(raw) > 256 {
		raw = raw[:256]
	}
	s := raw
	if i := strings.IndexByte(s, ','); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return netip.Addr{}, false
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap().WithZone(""), true
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	s = strings.Trim(s, "[]")
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap().WithZone(""), true
}

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

func isProtected(a netip.Addr) bool {
	return !a.IsValid() || a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() || cgnatPrefix.Contains(a)
}

func printable(s string, max int) string {
	b := []byte(s)
	if len(b) > max {
		b = b[:max]
	}
	for i, c := range b {
		if c < 0x20 || c > 0x7e {
			b[i] = ' '
		}
	}
	return strings.TrimSpace(string(b))
}

// Paths the rule server tailors to one workspace (the key `tailored` of the rules document, version 1):
//
//	watch   paths to look at only. A request to one is passed to the application untouched, whatever other list of
//	        the rule server names the path, and the middleware reports the class of status the application answered
//	        with. A built-in decoy path, or one of the operator's own (ExtraDecoys), stays a decoy;
//	decoys  decoy paths that match as written (`cs: false` asks for the lower-case comparison of the other lists)
//	        and only for the methods named (`m`, by default GET and HEAD).
//
// An entry that fails a check, or carries a field this engine does not know, is dropped by itself; a version this
// engine does not know, or a section over 16 KiB, drops the whole key. The map goes from the lower-case path to its
// entry.
const (
	tailoredCap   = "td1"
	tailoredMax   = 64
	tailoredBytes = 16 * 1024
)

type tailoredDecoy struct {
	p, k string
	cs   bool
	m    []string
}

type tailoredEntry struct {
	watch  string // "" when the path is not watched
	decoys []tailoredDecoy
}

type tailoredLists struct {
	byPath                  map[string]*tailoredEntry
	watch, decoys, rejected int
}

var tailoredDefaultMethods = []string{"GET", "HEAD"}

func tailoredPath(v any) (string, bool) {
	p, ok := v.(string)
	if !ok || len(p) < 4 || len(p) > 256 || p[0] != '/' || p[len(p)-1] == '/' || strings.Contains(p, "//") {
		return "", false
	}
	for i := 0; i < len(p); i++ {
		if c := p[i]; c < 0x21 || c > 0x7e || c == '?' || c == '#' || c == '%' {
			return "", false
		}
	}
	return p, true
}

func tailoredMethod(v any) (string, bool) {
	m, ok := v.(string)
	if !ok || len(m) < 1 || len(m) > 10 {
		return "", false
	}
	for i := 0; i < len(m); i++ {
		if m[i] < 'A' || m[i] > 'Z' {
			return "", false
		}
	}
	return m, true
}

func compileTailored(raw json.RawMessage) tailoredLists {
	out := tailoredLists{}
	if len(raw) == 0 {
		return out
	}
	// The size is that of the section without the white space between its parts.
	var compact bytes.Buffer
	if json.Compact(&compact, raw) != nil || compact.Len() > tailoredBytes {
		return out
	}
	var sec map[string]any
	if json.Unmarshal(raw, &sec) != nil || sec == nil {
		return out
	}
	if v, ok := sec["v"].(float64); !ok || v != 1 {
		return out
	}
	out.byPath = map[string]*tailoredEntry{}
	at := func(p string) *tailoredEntry {
		k := strings.ToLower(p)
		e := out.byPath[k]
		if e == nil {
			e = &tailoredEntry{}
			out.byPath[k] = e
		}
		return e
	}
	watch, _ := sec["watch"].([]any)
	for i, x := range watch {
		if i >= tailoredMax {
			break
		}
		it, _ := x.(map[string]any)
		p, ok := tailoredPath(it["p"])
		// A built-in decoy path is never one to look at: nothing the rule server sends switches a built-in decoy off.
		if _, builtIn := edgeDecoys[strings.ToLower(p)]; it == nil || len(it) != 1 || !ok || builtIn {
			out.rejected++
			continue
		}
		if e := at(p); e.watch == "" {
			e.watch = p
			out.watch++
		}
	}
	decoys, _ := sec["decoys"].([]any)
	for i, x := range decoys {
		if i >= tailoredMax {
			break
		}
		it, _ := x.(map[string]any)
		p, ok := tailoredPath(it["p"])
		if it == nil || !ok || RuleIsTooBroad("decoy", p) {
			out.rejected++
			continue
		}
		d := tailoredDecoy{p: p, k: "env", cs: true, m: tailoredDefaultMethods}
		for name, v := range it {
			switch name {
			case "p":
			case "k":
				k, isText := v.(string)
				if !isText {
					ok = false
				} else if k != "" {
					d.k = cut(k, 16)
				}
			case "cs":
				cs, isBool := v.(bool)
				if !isBool {
					ok = false
				}
				d.cs = cs
			case "m":
				list, isList := v.([]any)
				if !isList || len(list) < 1 || len(list) > 8 {
					ok = false
					break
				}
				d.m = make([]string, 0, len(list))
				for _, mv := range list {
					m, good := tailoredMethod(mv)
					if !good {
						ok = false
						break
					}
					d.m = append(d.m, m)
				}
			default:
				ok = false
			}
		}
		if !ok {
			out.rejected++
			continue
		}
		e := at(p)
		e.decoys = append(e.decoys, d)
		out.decoys++
	}
	return out
}

func compile(d listsDoc, tailored bool) compiledLists {
	out := compiledLists{
		block:     newIPSet(),
		dynDecoys: make(map[string]string),
		// One printable line only: the notice is embedded in decoy bodies.
		serverNotice: printable(d.ServerNotice, 400),
	}
	for i, raw := range d.IP {
		if i >= 50000 {
			break
		}
		// As for a range: an IPv6 address of a block list lies in global unicast space (2000::/3).
		if a, ok := parseIP(raw); ok && !isProtected(a) && (a.Is4() || a.As16()[0]&0xe0 == 0x20) {
			out.block.exact[a] = struct{}{}
		}
	}
	// Blast-radius guard: private ranges and anything broader than /20 (IPv4) or /48 (IPv6) are ignored.
	for i, raw := range d.CIDR {
		if i >= 10000 {
			break
		}
		if !out.block.add(raw, 20, 48, true) {
			out.rejected++
		}
	}
	out.rejectedRanges = out.rejected
	n := 0
	for k, v := range d.DynamicDecoys {
		if n++; n > 256 {
			break
		}
		if !strings.HasPrefix(k, "/") {
			continue
		}
		if RuleIsTooBroad("decoy", k) {
			out.rejected++
			continue
		}
		if v == "" {
			v = "env"
		}
		if len(v) > 16 {
			v = v[:16]
		}
		out.dynDecoys[strings.ToLower(k)] = v
	}
	for i, p := range d.DynamicPrefixes {
		if i >= 128 {
			break
		}
		if !strings.HasPrefix(p, "/") || len(p) < 3 {
			continue
		}
		if RuleIsTooBroad("prefix", p) {
			out.rejected++
			continue
		}
		out.dynPrefixes = append(out.dynPrefixes, strings.ToLower(p))
	}
	for i, u := range d.DynamicUAs {
		if i >= 128 {
			break
		}
		if len(u) < 4 {
			continue
		}
		if RuleIsTooBroad("ua", u) {
			out.rejected++
			continue
		}
		out.dynUAs = append(out.dynUAs, strings.ToLower(u))
	}
	if tailored {
		out.tailored = compileTailored(d.Tailored)
	}
	return out
}

func (s *Shield) h(label string) string {
	m := hmac.New(sha256.New, s.ck)
	m.Write([]byte(label))
	return hex.EncodeToString(m.Sum(nil))
}

// token: a canary is "<prefix>_<nonce><mac>". The prefix and the MAC key come from the seed (different for every
// installation), the nonce from the requester and the path (so each requester gets its own stable value, and the token
// says nothing about when it was issued).
func (s *Shield) token(ip, path string) string {
	// While the `chain` section is in force a canary also says who it was given to (see canaryFor).
	if ip != "" && s.chain.Load() != nil {
		kind := "0"
		if path == "dlp" {
			kind = "1"
		}
		return s.canaryFor(ip, kind, s.h("n|" + ip + "|" + path)[:3])
	}
	nonce := s.h("n|" + ip + "|" + path)[:12]
	if ip != "" {
		s.mu.Lock()
		if len(s.issued) >= 4096 {
			for k := range s.issued {
				delete(s.issued, k)
				break
			}
		}
		s.issued[nonce] = ip
		s.mu.Unlock()
	}
	// A canary put into a response in place of a real value is signed under a label of its own, so that every
	// worker can tell, when it comes back, that it is one of those (reported as kind "dlp").
	label := "m|"
	if path == "dlp" {
		label = "md|"
	}
	return s.pfx + "_" + nonce + s.h(label + nonce)[:20]
}

// MintCanary returns the canary this installation hands to the given requester for the given kind or path.
func (s *Shield) MintCanary(ip, kind string) string {
	ipStr := ""
	if a, ok := parseIP(ip); ok {
		ipStr = a.String()
	}
	if kind == "" {
		kind = "env"
	}
	return s.token(ipStr, cut(strings.ToLower(kind), 64))
}

// A planted canary is a value the operator stores where no honest client reads it (a made-up admin row, an unused
// entry of a secret store). It is a canary followed by its own name in hex, so every worker that shares the seed can
// say which one came back, without a table (the name is not readable in it).
var plantedLabelRx = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,23}$`)

// PlantCanary returns a canary to plant in your own data: "<prefix>_<nonce><mac><kind and label, masked, in hex>" (an
// API key gets "sk_" in front). The kind is "key", "bearer", "session" or "reset". The value is derived from the seed
// and the label alone, so the same label gives the same value on every worker and after a restart, and nothing has to
// be stored for it to be recognised. The label is 1 to 24 characters of a-z, 0-9, "_", "." and "-". An engine without
// a seed (and without a pairing secret) returns an error: no other worker would recognise the value.
func (s *Shield) PlantCanary(label, kind string) (string, error) {
	k := ""
	switch kind {
	case "key":
		k = "k"
	case "bearer":
		k = "b"
	case "session":
		k = "s"
	case "reset":
		k = "r"
	}
	if !plantedLabelRx.MatchString(label) {
		return "", errors.New(`redmeshield: PlantCanary: the label must be 1 to 24 characters of a-z, 0-9, "_", "." and "-", starting with a letter or a digit`)
	}
	if k == "" {
		return "", errors.New("redmeshield: PlantCanary: the kind must be one of key, bearer, session, reset")
	}
	if !s.seeded && s.secret == "" {
		// Without a seed (or a pairing secret) the key is random per process: no other worker would know the value.
		return "", errors.New("redmeshield: PlantCanary: REDME_SHIELD_SEED is not set, so a planted canary would not be recognised by another worker or after a restart. Set the seed first")
	}
	plain := []byte(k + label)
	nonce := s.h("pn|" + k + label)[:12]
	// The name is not readable in the value: it is mixed with bytes only this installation can derive.
	pad, _ := hex.DecodeString(s.h("px|" + nonce))
	for i := range plain {
		plain[i] ^= pad[i]
	}
	head := ""
	if k == "k" {
		head = "sk_"
	}
	return head + s.pfxU + nonce + s.h("mp|" + nonce)[:20] + hex.EncodeToString(plain), nil
}

// plantedLabel reads the label of a planted canary from what follows it. "" when that is not the name it was made
// with.
func (s *Shield) plantedLabel(nonce, rest string) string {
	n := 0
	for n < len(rest) && n < 50 && ((rest[n] >= '0' && rest[n] <= '9') || (rest[n] >= 'a' && rest[n] <= 'f')) {
		n++
	}
	n -= n % 2
	if n < 4 {
		return ""
	}
	raw, err := hex.DecodeString(rest[:n])
	if err != nil {
		return ""
	}
	pad, _ := hex.DecodeString(s.h("px|" + nonce))
	for i := range raw {
		raw[i] ^= pad[i]
	}
	text := string(raw)
	if strings.IndexByte(plantedKinds, text[0]) < 0 || !plantedLabelRx.MatchString(text[1:]) {
		return ""
	}
	if !hmac.Equal([]byte(s.h("pn|" + text)[:12]), []byte(nonce)) {
		return ""
	}
	return text[1:]
}

func isHex32(b string) bool {
	if len(b) != 32 {
		return false
	}
	for i := 0; i < 32; i++ {
		c := b[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// canaryBudget is what one request may spend on looking for a canary. n counts the candidates in the exact form of a
// canary (each costs keyed hashes), w the places where only the prefix stands (each costs a comparison). Without
// split, n counts every occurrence of the prefix and w is not used.
type canaryBudget struct {
	n, w  int
	split bool
}

// canaryIn searches by position: every "<prefix>_" occurrence (up to canaryMaxWindows within the first
// canaryScanBytes) is checked. It returns the nonce of a valid token, or "". The nonce has 12 characters and may be
// followed by one more: "d" a token that replaced a value in a response; "o", "p", "z" a token of the second form (it
// starts with the mark of the address it was given to) from a decoy, a replaced value, a follow-up page; "t" a planted
// canary (see PlantCanary), followed by its label when the label is intact.
func (s *Shield) canaryIn(t string, budget *int) string {
	b := canaryBudget{n: *budget}
	hit := s.canaryScan(t, &b)
	*budget = b.n
	return hit
}

func (s *Shield) canaryScan(t string, b *canaryBudget) string {
	if len(t) > canaryScanBytes {
		t = t[:canaryScanBytes]
	}
	pu := s.pfxU
	off := 0
	for b.n > 0 {
		i := strings.Index(t[off:], pu)
		if i < 0 {
			return ""
		}
		i += off
		body := ""
		shaped := false
		if i+37 <= len(t) {
			body = t[i+5 : i+37]
			shaped = isHex32(body)
		}
		// A request has one budget for candidates in the form of a canary and one for places where only the prefix
		// stands.
		if shaped || !b.split {
			b.n--
		} else if b.w--; b.w <= 0 {
			return ""
		}
		if shaped {
			if hmac.Equal([]byte(body[12:]), []byte(s.h("m|" + body[:12])[:20])) {
				return body[:12]
			}
			if hmac.Equal([]byte(body[12:]), []byte(s.h("md|" + body[:12])[:20])) {
				return body[:12] + "d"
			}
			if hmac.Equal([]byte(body[12:]), []byte(s.h("m2|" + body[:12])[:20])) {
				switch body[8] {
				case '1':
					return body[:12] + "p"
				case '2':
					return body[:12] + "z"
				}
				return body[:12] + "o"
			}
			if hmac.Equal([]byte(body[12:]), []byte(s.h("mp|" + body[:12])[:20])) {
				return body[:12] + "t" + s.plantedLabel(body[:12], cut(t[i+37:], 50))
			}
		}
		off = i + 5
	}
	return ""
}

// VerifyCanary reports whether the text carries a canary minted by this installation.
func (s *Shield) VerifyCanary(blob string) bool {
	n := canaryMaxWindows
	return s.canaryIn(blob, &n) != ""
}

// pct5f reads an encoded underscore (%5f, %5F) as the character itself. A value without one is returned as it is, with
// no copy made: it is asked of every header of a request.
func pct5f(v string) string {
	if !strings.Contains(v, "%5f") && !strings.Contains(v, "%5F") {
		return v
	}
	var b []byte
	last := 0
	for i := 0; i < len(v); {
		j := strings.Index(v[i:], "%5")
		if j < 0 {
			break
		}
		j += i
		if j+2 < len(v) && (v[j+2] == 'f' || v[j+2] == 'F') {
			if b == nil {
				b = make([]byte, 0, len(v))
			}
			b = append(b, v[last:j]...)
			b = append(b, '_')
			last, i = j+3, j+3
		} else {
			i = j + 2
		}
	}
	if b == nil {
		return v
	}
	return string(append(b, v[last:]...))
}

// look reports the canary a value carries, "" when it carries none. A value of a request that spent the budget of the
// request counts as a canary (canaryStuffed): the request holds eight values in the exact form of this installation's
// canaries that are none, or its canary prefix hundreds of times, and nothing ordinary looks like that. Filling a
// request with look-alikes must not hide a real canary behind them.
func (s *Shield) look(v string, b *canaryBudget) string {
	if len(v) > canaryScanBytes {
		v = v[:canaryScanBytes]
	}
	if !strings.Contains(v, s.pfx) {
		return ""
	}
	// The budget was spent on an earlier value: this one counts only when it holds a value in the whole form of a
	// canary. The prefix alone, four characters that any text may contain, says nothing.
	spent := b.n <= 0 || b.w <= 0
	hit := s.canaryScan(v, b)
	if hit == "" && b.n > 0 && strings.Contains(v, "%5") {
		hit = s.canaryScan(pct5f(v), b)
	}
	if hit == "" && (b.n <= 0 || b.w <= 0) {
		if spent && !s.canaryShaped(v) && !(strings.Contains(v, "%5") && s.canaryShaped(pct5f(v))) {
			return ""
		}
		hit = canaryStuffed
	}
	return hit
}

// canaryShaped: the text holds the prefix, `_` and 32 characters in the form of a canary's body. No keyed hash is
// computed; the first canaryMaxPrefixes places where the prefix stands are looked at.
func (s *Shield) canaryShaped(t string) bool {
	off := 0
	for k := 0; k < canaryMaxPrefixes; k++ {
		i := strings.Index(t[off:], s.pfxU)
		if i < 0 {
			return false
		}
		i += off
		if i+37 <= len(t) && isHex32(t[i+5:i+37]) {
			return true
		}
		off = i + 5
	}
	return false
}

// scannerSig: which scanner signature a User-Agent carries ("" = none). Remembered per distinct string (bounded).
func (s *Shield) scannerSig(ua string) string {
	if v, ok := s.uaSig.Load(ua); ok {
		return v.(string)
	}
	sig := ""
	uaL := strings.ToLower(ua)
	for _, x := range scannerUAs {
		if strings.Contains(uaL, x) {
			sig = x
			break
		}
	}
	if len(ua) <= 512 && s.uaSigN.Load() < 1024 {
		if _, loaded := s.uaSig.LoadOrStore(ua, sig); !loaded {
			s.uaSigN.Add(1)
		}
	}
	return sig
}

func (s *Shield) headlessSig(ua string) string {
	if v, ok := s.hlSig.Load(ua); ok {
		return v.(string)
	}
	sig := ""
	uaL := strings.ToLower(ua)
	for _, x := range headlessUAs {
		if strings.Contains(uaL, x) {
			sig = x
			break
		}
	}
	if len(ua) <= 512 && s.hlSigN.Load() < 1024 {
		if _, loaded := s.hlSig.LoadOrStore(ua, sig); !loaded {
			s.hlSigN.Add(1)
		}
	}
	return sig
}

// findCanary: where a replayed canary can arrive, and what it proves. Returns the nonce and where it was found.
//
// where "credential": a header a client fills on purpose (Authorization, Proxy-Authorization, X-Api-Key and other
// headers whose name says key / token / secret / auth / password / credential). Only this quarantines the caller.
// The URL, Referer, another header, or a credential header in a request a browser assembled (Sec-Fetch-Site or Origin
// in the form a browser writes them, or, for a Basic credential, Upgrade-Insecure-Requests: 1; see sentByBrowser) can
// be filled by a page on another site through a visitor's browser (an
// image link is enough), so the caller may be a victim: the request is refused and reported (canary_seen), the address
// is not quarantined.
// A canary in a Cookie is reported and nothing else: a cookie can be planted in a visitor's browser and would then be
// sent with every request, so refusing it would lock that visitor out until the cookie is gone.
//
// The work for one request is bounded: of the headers whose name does not say that they hold a credential only the first
// canaryMaxHeaders are looked at (the order of a Go map is random), the headers that do are always looked at, so that a
// real canary cannot be pushed out of sight with a row of other headers. A header is looked at up to canaryScanBytes of
// its values, and the whole request spends the two budgets of canaryBudget.
// onlyBasic: every credential of an Authorization header (its lines, and the parts of a line divided by commas) is a
// Basic credential. At most 2048 bytes and eight credentials are read; more than that is not what a page load sends.
func onlyBasic(vs []string) bool {
	n, size := 0, 0
	for _, v := range vs {
		if size += len(v) + 2; size > 2050 {
			return false
		}
		for {
			c := strings.IndexByte(v, ',')
			part := v
			if c >= 0 {
				part = v[:c]
			}
			if n++; n > 8 || !hasFoldPrefix(strings.TrimSpace(part), "basic ") {
				return false
			}
			if c < 0 {
				break
			}
			v = v[c+1:]
		}
	}
	return n > 0
}

func (s *Shield) findCanary(r *http.Request, pl string) (string, string) {
	budget := canaryBudget{n: canaryMaxChecks, w: canaryMaxPrefixes, split: true}
	weakHit, weakWhere, cookieHit := "", "", ""
	n := 0
	for k, vs := range r.Header {
		// Past the first headers only those that hold a credential are still looked at. (A request with a few headers
		// never asks for the name.)
		if n++; n > canaryMaxHeaders && !credentialHeader(k) {
			continue
		}
		// The values of a header are looked at as the one list they are (cut at the scan limit, as a joined value is).
		used := 0
		for _, v := range vs {
			if used >= canaryScanBytes {
				break
			}
			if room := canaryScanBytes - used; len(v) > room {
				v = v[:room]
			}
			used += len(v) + 2
			if len(v) < 37 {
				continue
			}
			hit := s.look(v, &budget)
			// An Authorization header can come as several credentials: several lines, or one line divided by commas.
			auth := k == "Authorization" || k == "Proxy-Authorization"
			if hit == "" && auth && len(v) <= 2048 {
				rest := v
				for i := 0; i < 8 && rest != "" && hit == ""; i++ {
					part := rest
					if c := strings.IndexByte(rest, ','); c >= 0 {
						part, rest = rest[:c], rest[c+1:]
					} else {
						rest = ""
					}
					if part = strings.TrimSpace(part); !hasFoldPrefix(part, "basic ") {
						continue
					}
					raw := strings.TrimRight(strings.TrimSpace(part[6:]), "=")
					if dec, err := base64.RawStdEncoding.DecodeString(raw); err == nil {
						hit = s.look(string(dec), &budget)
					}
				}
			}
			if hit == "" {
				continue
			}
			kl := strings.ToLower(k)
			if kl != "cookie" && kl != "set-cookie" && credentialHeader(k) {
				// Upgrade-Insecure-Requests counts for a Basic credential only (see sentByBrowser): a header that holds
				// anything besides Basic credentials was not written by a page load.
				basic := auth && onlyBasic(vs)
				if sentByBrowser(r, basic) {
					return hit, "browser"
				}
				return hit, "credential"
			}
			if kl == "cookie" {
				cookieHit = hit
			} else if weakHit == "" {
				weakHit, weakWhere = hit, "header"
				if kl == "referer" {
					weakWhere = kl
				}
			}
		}
	}
	if weakHit != "" {
		return weakHit, weakWhere
	}
	if hit := s.look(r.URL.RawQuery, &budget); hit != "" {
		return hit, "url"
	}
	if hit := s.look(pl, &budget); hit != "" {
		return hit, "url"
	}
	if cookieHit != "" {
		return cookieHit, "cookie"
	}
	return "", ""
}

// headerShape: a few words that say how a request was put together, for a report: the kind of Accept it carries
// (ac:html, ac:json, ac:any, ac:other), whether it has Accept-Language (al), fetch metadata of a browser (sf, or
// sf:xsite for a request from another site or for a part of a page: an image, a script), client hints (ch), and
// whether an Authorization header (au) or a Cookie header (ck) is present. The words come from this fixed list,
// joined by "|". No value of a header is part of it.
func headerShape(h http.Header) string {
	var b []byte
	add := func(w string) {
		if len(b) > 0 {
			b = append(b, '|')
		}
		b = append(b, w...)
	}
	if v := h["Accept"]; len(v) > 0 && v[0] != "" {
		ac := strings.ToLower(cut(v[0], 512))
		switch {
		case strings.Contains(ac, "text/html"):
			add("ac:html")
		case strings.Contains(ac, "application/json"):
			add("ac:json")
		case strings.Contains(ac, "*/*"):
			add("ac:any")
		default:
			add("ac:other")
		}
	}
	if _, ok := h["Accept-Language"]; ok {
		add("al")
	}
	site, hasSite := h["Sec-Fetch-Site"]
	dest, hasDest := h["Sec-Fetch-Dest"]
	_, hasMode := h["Sec-Fetch-Mode"]
	_, hasUser := h["Sec-Fetch-User"]
	if hasSite || hasDest || hasMode || hasUser {
		xsite := len(site) > 0 && strings.EqualFold(strings.TrimSpace(site[0]), "cross-site")
		if !xsite && len(dest) > 0 {
			switch strings.ToLower(strings.TrimSpace(dest[0])) {
			case "image", "img", "script", "style", "font", "audio", "video", "track", "embed", "object":
				xsite = true
			}
		}
		if xsite {
			add("sf:xsite")
		} else {
			add("sf")
		}
	}
	_, ch1 := h["Sec-Ch-Ua"]
	_, ch2 := h["Sec-Ch-Ua-Mobile"]
	_, ch3 := h["Sec-Ch-Ua-Platform"]
	if ch1 || ch2 || ch3 {
		add("ch")
	}
	if _, ok := h["Authorization"]; ok {
		add("au")
	}
	if _, ok := h["Cookie"]; ok {
		add("ck")
	}
	return string(b)
}

// sentByBrowser: the request was assembled by a web browser. It carries Sec-Fetch-Site or Origin in the form a browser
// writes them, or (pageLoad) Upgrade-Insecure-Requests: 1, which a browser sends with a page load, also to plain-http
// sites, where Sec-Fetch-Site is left out. A page - another site's, or the application's own script copying a value out
// of a link - can make a browser ask for any path and put a value into a URL, a cookie or a Basic credential, so such a
// request does not prove who wanted it. Requests from tools carry none of these headers (or none in this form: a
// header a tool adds as it likes does not make it a browser). The first line of a repeated header counts.
//
// pageLoad is false where a page load cannot be the cause: a page cannot make a browser load a page with a credential
// header of its own choosing (other than Basic, through the address).
//
// The checks are written by hand, byte by byte, for the pattern  (?i)^(?:null|[a-z][a-z0-9+.-]{0,31}://[^\s/]{1,255})$
// on an Origin of at most 300 bytes, trimmed; a header value is read the way the Node engine reads it (every byte is
// one character of Latin-1, see browserSpace).
func sentByBrowser(r *http.Request, pageLoad bool) bool {
	h := r.Header
	if v := h["Sec-Fetch-Site"]; len(v) > 0 && secFetchSiteForm(browserTrim(v[0])) {
		return true
	}
	if v := h["Origin"]; len(v) > 0 && len(v[0]) <= 300 && originForm(browserTrim(v[0])) {
		return true
	}
	if pageLoad {
		if v := h["Upgrade-Insecure-Requests"]; len(v) > 0 && browserTrim(v[0]) == "1" {
			return true
		}
	}
	return false
}

// browserSpace: what the pattern's \s and a trim take for white space in a header value (HT, LF, VT, FF, CR, space and
// the no-break space byte 0xA0, as the Node engine sees the bytes).
func browserSpace(b byte) bool { return (b >= 0x09 && b <= 0x0d) || b == ' ' || b == 0xa0 }

func browserTrim(s string) string {
	i, j := 0, len(s)
	for i < j && browserSpace(s[i]) {
		i++
	}
	for j > i && browserSpace(s[j-1]) {
		j--
	}
	return s[i:j]
}

// hasFoldPrefix: s starts with the ASCII text p (given in lower case), in any case.
func hasFoldPrefix(s, p string) bool {
	if len(s) < len(p) {
		return false
	}
	for i := 0; i < len(p); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c |= 0x20
		}
		if c != p[i] {
			return false
		}
	}
	return true
}

// secFetchSiteForm: one of the four values a browser sends (any case).
func secFetchSiteForm(v string) bool {
	switch len(v) {
	case 4:
		return hasFoldPrefix(v, "none")
	case 9:
		return hasFoldPrefix(v, "same-site")
	case 10:
		return hasFoldPrefix(v, "cross-site")
	case 11:
		return hasFoldPrefix(v, "same-origin")
	}
	return false
}

// originForm: `null`, or scheme://host[:port] with nothing after the host - the form of an Origin header.
func originForm(v string) bool {
	if len(v) == 4 && hasFoldPrefix(v, "null") {
		return true
	}
	if len(v) == 0 || !((v[0] >= 'a' && v[0] <= 'z') || (v[0] >= 'A' && v[0] <= 'Z')) {
		return false
	}
	i := 1
	for i < len(v) {
		c := v[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '+' || c == '.' || c == '-') {
			break
		}
		i++
	}
	if i-1 > 31 || len(v)-i < 4 || v[i] != ':' || v[i+1] != '/' || v[i+2] != '/' {
		return false
	}
	host := v[i+3:]
	if len(host) > 255 {
		return false
	}
	for k := 0; k < len(host); k++ {
		if host[k] == '/' || browserSpace(host[k]) {
			return false
		}
	}
	return true
}

// credentialHeader: the name of a header says that it holds a credential (auth, key, token, secret, passw or credential
// in it, in any case). It is asked of every header name of a request, so it makes no copy of the name.
func credentialHeader(name string) bool {
	for i := 0; i < len(name); i++ {
		var rest string
		switch name[i] | 0x20 {
		case 'a':
			rest = "uth"
		case 'k':
			rest = "ey"
		case 't':
			rest = "oken"
		case 's':
			rest = "ecret"
		case 'p':
			rest = "assw"
		case 'c':
			rest = "redential"
		default:
			continue
		}
		if len(name)-i-1 >= len(rest) && strings.EqualFold(name[i+1:i+1+len(rest)], rest) {
			return true
		}
	}
	return false
}

// qGlobal: the address lies in global unicast space (2000::/3), Teredo (2001:0::/32) excepted. That is where a
// quarantine names an IPv6 client by its /64 (see qKey).
func qGlobal(b *[16]byte) bool {
	return b[0]&0xe0 == 0x20 && !(b[0] == 0x20 && b[1] == 0x01 && b[2] == 0 && b[3] == 0)
}

// qKey is what a quarantine names for a client address. An IPv6 address in global unicast space (2000::/3, without
// Teredo 2001:0::/32) is named by its /64, the network a provider hands to one customer: the key is the network
// address, and every address of that /64 has the same one. Every other address is its own key.
func qKey(a netip.Addr) netip.Addr {
	if !a.Is6() {
		return a
	}
	b := a.As16()
	if !qGlobal(&b) {
		return a
	}
	for i := 8; i < 16; i++ {
		b[i] = 0
	}
	return netip.AddrFrom16(b)
}

// qSubnet is the network whose quarantines are counted together for a key: the /24 of an IPv4 address, the /48 of a
// /64. Other keys are not counted.
func qSubnet(k netip.Addr) (netip.Prefix, bool) {
	if k.Is4() {
		return netip.PrefixFrom(k, 24).Masked(), true
	}
	if k.Is6() && qKey(k) == k {
		// a key in the space where qKey names /64s is one of them (an address there is never its own key otherwise)
		if b := k.As16(); qGlobal(&b) {
			return netip.PrefixFrom(k, 48).Masked(), true
		}
	}
	return netip.Prefix{}, false
}

// qWideNames are the two wider networks that hold a key: its /56 and its /48. ok is false for a key that is no /64 of
// global unicast space (IPv4, NAT64, Teredo and the rest have no wider name).
func qWideNames(k netip.Addr) (p56, p48 netip.Prefix, ok bool) {
	if !k.Is6() || qKey(k) != k {
		return p56, p48, false
	}
	if b := k.As16(); !qGlobal(&b) {
		return p56, p48, false
	}
	return netip.PrefixFrom(k, 56).Masked(), netip.PrefixFrom(k, 48).Masked(), true
}

func qDec(m map[netip.Prefix]int, p netip.Prefix) {
	if n := m[p] - 1; n > 0 {
		m[p] = n
	} else {
		delete(m, p)
	}
}

// caller holds s.mu; k is a key (see qKey)
func (s *Shield) qDeleteLocked(k netip.Addr) {
	if _, ok := s.quarantine[k]; !ok {
		return
	}
	delete(s.quarantine, k)
	if sub, ok := qSubnet(k); ok {
		qDec(s.qSub, sub)
	}
	if p56, _, ok := qWideNames(k); ok {
		qDec(s.qSub56, p56)
	}
}

// qSweepLocked drops the quarantines that have run out, so that the count of a network holds live ones only. At most
// once a second, and never more entries than the table may hold. Caller holds s.mu.
func (s *Shield) qSweepLocked(now time.Time) {
	if now.Sub(s.qSwept) < time.Second && !now.Before(s.qSwept) {
		return
	}
	s.qSwept = now
	n := 0
	for k, exp := range s.quarantine {
		if n++; n > 4096 {
			break
		}
		if !now.Before(exp) {
			s.qDeleteLocked(k)
		}
	}
	s.qWideDropLocked(now)
}

// qWideDropLocked drops the wide quarantines that have run out. Caller holds s.mu.
func (s *Shield) qWideDropLocked(now time.Time) {
	for p, exp := range s.qWide {
		if !now.Before(exp) {
			delete(s.qWide, p)
		}
	}
	if len(s.qWide) == 0 {
		s.qWideEnd = time.Time{}
	}
}

// qWideSetLocked quarantines a whole /56 or /48 until exp. Caller holds s.mu.
func (s *Shield) qWideSetLocked(p netip.Prefix, now, exp time.Time) {
	if _, had := s.qWide[p]; !had && len(s.qWide) >= quarantineWideMax {
		s.qWideDropLocked(now)
		drop := 0
		if len(s.qWide) >= quarantineWideMax {
			drop = quarantineWideMax / 4
		}
		for k := range s.qWide {
			if drop <= 0 {
				break
			}
			delete(s.qWide, k)
			drop--
		}
	}
	s.qWide[p] = exp
	if exp.After(s.qWideEnd) {
		s.qWideEnd = exp
	}
}

// unquarantineAddr lifts the local quarantine of an address: its own entry (for an IPv6 address the one of its /64, and
// the one of the /56 and of the /48 that hold it, if those are quarantined as a whole) and the entries that name it
// together with a forwarded client or a User-Agent.
func (s *Shield) unquarantineAddr(a netip.Addr) {
	k := qKey(a)
	pre := k.String() + "|"
	s.mu.Lock()
	s.qDeleteLocked(k)
	if p56, p48, ok := qWideNames(k); ok {
		delete(s.qWide, p56)
		delete(s.qWide, p48)
		if len(s.qWide) == 0 {
			s.qWideEnd = time.Time{}
		}
	}
	for key := range s.scopedQ {
		if key[0] == k {
			delete(s.scopedQ, key)
		}
	}
	for key := range s.uaQ {
		if strings.HasPrefix(key, pre) {
			delete(s.uaQ, key)
		}
	}
	s.mu.Unlock()
}

func (s *Shield) quarantineIP(raw string, ttl time.Duration) {
	a, ok := parseIP(raw)
	if !ok {
		return
	}
	s.quarantineAddr(a, netip.Addr{}, ttl)
}

// quarantineAddr: a valid `scope` narrows the quarantine to one forwarded client behind a shared address (CDN edge,
// corporate proxy) whenever the proxy topology was not declared, so one probe never locks out everyone behind it.
func (s *Shield) quarantineAddr(a, scope netip.Addr, ttl time.Duration) bool {
	return s.quarantineKey(a, scope, "", ttl)
}

// quarantineKey returns true when the address (or address + scope) was not quarantined before. uaKey, when set,
// narrows the quarantine to one User-Agent behind the address (Options.QuarantineScope = "ip+ua").
func (s *Shield) quarantineKey(a, scope netip.Addr, uaKey string, ttl time.Duration) bool {
	if isProtected(a) || (s.allowIPs.size() > 0 && s.allowIPs.has(a)) {
		return false
	}
	if s.crw.on && s.crawlerOf(a, false) != "" {
		return false // last line of defence: a known crawler is never quarantined
	}
	// A declared proxy stands for every client it forwards: quarantined, it would refuse all of them in the same form.
	// The address is one of them when the header named proxies only, so the connecting proxy stands for the client.
	if s.trustedProxies != nil && !(scope.IsValid() && scope != a) && s.trustedProxies.has(a) {
		s.logOnce("warn", "proxy_not_quarantined", "The client address resolved for a request was one of the proxies declared in TrustedProxies, so no quarantine was set for it. Check the header that the proxy sets: it should name the client.")
		return false
	}
	if ttl <= 0 {
		ttl = s.quarantineTTL
	}
	if ttl > 24*time.Hour {
		ttl = 24 * time.Hour
	}
	now := time.Now()
	// The tables name the key of an address (its /64 for IPv6, see qKey); what is reported stays the address.
	rawA, rawScope := a, scope
	a = qKey(a)
	if scope.IsValid() {
		scope = qKey(scope)
	}
	widened := "" // the step taken when a /56 or a /48 was quarantined as a whole; told once the lock is released
	defer func() {
		if widened != "" {
			s.tellWidened(widened, now)
		}
	}()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.escalate {
		// Optional: first offence 2 minutes, second 10 minutes, then the full duration.
		n := s.strikes[a]
		if len(s.strikes) >= 4096 && n == 0 {
			for k := range s.strikes {
				delete(s.strikes, k)
				break
			}
		}
		s.strikes[a] = n + 1
		if n == 0 && ttl > 2*time.Minute {
			ttl = 2 * time.Minute
		} else if n == 1 && ttl > 10*time.Minute {
			ttl = 10 * time.Minute
		}
	}
	if uaKey != "" && !(rawScope.IsValid() && rawScope != rawA) {
		key := a.String() + "|" + uaKey
		exp, had := s.uaQ[key]
		if len(s.uaQ) > 2048 {
			for k, e := range s.uaQ {
				if !now.Before(e) {
					delete(s.uaQ, k)
				}
			}
			if len(s.uaQ) > 2048 {
				s.uaQ = make(map[string]time.Time)
			}
		}
		s.uaQ[key] = now.Add(ttl)
		return !(had && now.Before(exp))
	}
	if rawScope.IsValid() && rawScope != rawA {
		if len(s.scopedQ) > 2048 {
			for k, exp := range s.scopedQ {
				if !now.Before(exp) {
					delete(s.scopedQ, k)
				}
			}
			drop := 0
			if len(s.scopedQ) > 2048 {
				drop = 512
			}
			for k := range s.scopedQ {
				if drop <= 0 {
					break
				}
				delete(s.scopedQ, k)
				drop--
			}
		}
		key := [2]netip.Addr{a, scope}
		exp, had := s.scopedQ[key]
		s.scopedQ[key] = now.Add(ttl)
		return !(had && now.Before(exp))
	}
	// An IPv6 client that holds more than a /64 (a provider hands out /56s and /48s) is named by that network once
	// enough of its /64s were quarantined: 8 live ones in a /56 quarantine the whole /56, 64 in a /48 the whole /48
	// (the /48 only when QuarantineWiden is "48"). A wide quarantine is looked at only while one exists; the /64 entries
	// it replaces are left to run out.
	p56, p48, wide := qWideNames(a)
	if wide && len(s.qWide) > 0 {
		for _, p := range [2]netip.Prefix{p48, p56} {
			if exp, ok := s.qWide[p]; ok {
				if now.Before(exp) {
					s.qWideSetLocked(p, now, now.Add(ttl))
					return false
				}
				delete(s.qWide, p)
			}
		}
	}
	if _, exists := s.quarantine[a]; !exists {
		// At most 64 quarantines per /24 (IPv4) or /48 (the /64s of IPv6), counting the live ones only.
		if sub, ok := qSubnet(a); ok {
			up56 := func() bool { return wide && s.widen56 && s.qSub56[p56] >= quarantineWide56After }
			if up56() || s.qSub[sub] >= quarantinePerSubnet {
				s.qSweepLocked(now)
			}
			if up56() {
				s.qWideSetLocked(p56, now, now.Add(ttl))
				widened = "56"
				return true
			}
			if s.qSub[sub] >= quarantinePerSubnet {
				if wide && s.widen48 {
					s.qWideSetLocked(p48, now, now.Add(ttl))
					widened = "48"
					return true
				}
				return false
			}
			s.qSub[sub]++
			if wide {
				s.qSub56[p56]++
			}
		}
		if len(s.quarantine) > 4096 {
			for k, exp := range s.quarantine {
				if !now.Before(exp) {
					s.qDeleteLocked(k)
				}
			}
			// Still full: drop a quarter instead of wiping every entry at once.
			drop := 0
			if len(s.quarantine) > 4096 {
				drop = 1024
			}
			for k := range s.quarantine {
				if drop <= 0 {
					break
				}
				s.qDeleteLocked(k)
				drop--
			}
		}
	}
	_, existed := s.quarantine[a]
	s.quarantine[a] = now.Add(ttl)
	return !existed
}

// tellWidened says, at most once a minute, that a whole /56 or /48 was quarantined. No address is named.
func (s *Shield) tellWidened(step string, now time.Time) {
	s.mu.Lock()
	if now.Sub(s.qWideLog) < time.Minute && !now.Before(s.qWideLog) {
		s.mu.Unlock()
		return
	}
	s.qWideLog = now
	s.mu.Unlock()
	if step == "56" {
		s.emitLog("warn", "quarantine_widened", fmt.Sprintf("%d networks (/64) of one IPv6 /56 were quarantined, so the whole /56 is now quarantined for the quarantine time. A client that holds a /56 is not stopped by moving to another /64. Set QuarantineWiden (REDME_SHIELD_QUARANTINE_WIDEN) to \"off\" to quarantine single /64 networks only.", quarantineWide56After))
		return
	}
	s.emitLog("warn", "quarantine_widened", fmt.Sprintf("%d networks (/64) of one IPv6 /48 were quarantined, so the whole /48 is now quarantined for the quarantine time. A client that holds a /48 is not stopped by moving to another /64. QuarantineWiden (REDME_SHIELD_QUARANTINE_WIDEN) is \"48\"; \"56\", the default, does not go this far.", quarantinePerSubnet))
}

// ipRule reports why (if at all) this address would be refused, regardless of mode: "quarantine", "blocklist" or "".
// fleetOK is false where the shared quarantine must not apply: the address may be a shared intermediary (a forwarded
// client is known for it), or the request carries the QA token.
func (s *Shield) ipRule(a, scope netip.Addr, L *compiledLists, fleetOK bool) string {
	scopeOK := scope.IsValid() && !isProtected(scope)
	if isProtected(a) {
		if scopeOK && L.block.has(scope) {
			return "blocklist"
		}
		return ""
	}
	now := time.Now()
	// The local quarantine names the key of an address (see qKey); the lists of the rule server are matched as sent.
	k, ks := qKey(a), scope
	if ks.IsValid() {
		ks = qKey(ks)
	}
	s.mu.RLock()
	nq, ns, nw := len(s.quarantine), len(s.scopedQ), len(s.qWide)
	var exp, expS, expF time.Time
	var qok, sok, fok bool
	if nq > 0 {
		exp, qok = s.quarantine[k]
	}
	// A whole /56 or /48 that is quarantined: looked for only while one exists (see quarantineKey).
	var w56, w48 netip.Prefix
	var expW56, expW48 time.Time
	var ok56, ok48, dropWide bool
	if nw > 0 {
		if !now.Before(s.qWideEnd) {
			dropWide = true
		} else if p56, p48, ok := qWideNames(k); ok {
			w56, w48 = p56, p48
			expW56, ok56 = s.qWide[p56]
			expW48, ok48 = s.qWide[p48]
		}
	}
	if ns > 0 && scope.IsValid() {
		expS, sok = s.scopedQ[[2]netip.Addr{k, ks}]
	}
	if fleetOK && len(s.fleet) > 0 {
		expF, fok = s.fleet[a]
	}
	s.mu.RUnlock()
	if qok {
		if now.Before(exp) {
			return "quarantine"
		}
		s.mu.Lock()
		if cur, still := s.quarantine[k]; still && !now.Before(cur) {
			s.qDeleteLocked(k)
		}
		s.mu.Unlock()
	}
	if dropWide {
		s.mu.Lock()
		s.qWideDropLocked(now)
		s.mu.Unlock()
	}
	if ok56 || ok48 {
		if (ok48 && now.Before(expW48)) || (ok56 && now.Before(expW56)) {
			return "quarantine"
		}
		s.mu.Lock()
		if cur, still := s.qWide[w56]; ok56 && still && !now.Before(cur) {
			delete(s.qWide, w56)
		}
		if cur, still := s.qWide[w48]; ok48 && still && !now.Before(cur) {
			delete(s.qWide, w48)
		}
		if len(s.qWide) == 0 {
			s.qWideEnd = time.Time{}
		}
		s.mu.Unlock()
	}
	if sok {
		if now.Before(expS) {
			return "quarantine"
		}
		s.mu.Lock()
		if cur, still := s.scopedQ[[2]netip.Addr{k, ks}]; still && !now.Before(cur) {
			delete(s.scopedQ, [2]netip.Addr{k, ks})
		}
		s.mu.Unlock()
	}
	if fok {
		if now.Before(expF) {
			return "fleet"
		}
		s.mu.Lock()
		if cur, still := s.fleet[a]; still && cur.Equal(expF) {
			delete(s.fleet, a)
		}
		s.mu.Unlock()
	}
	if L.block.has(a) || (scopeOK && L.block.has(scope)) {
		return "blocklist"
	}
	return ""
}

// BlockedIP reports whether enforcement would refuse this address right now.
func (s *Shield) BlockedIP(raw string) bool {
	if s.Disabled || s.Mode != "enforce" {
		return false
	}
	a, ok := parseIP(raw)
	if !ok || (s.allowIPs.size() > 0 && s.allowIPs.has(a)) {
		return false
	}
	s.mu.RLock()
	L := s.lists
	s.mu.RUnlock()
	rule := s.ipRule(a, netip.Addr{}, &L, true)
	if rule == "" {
		return false
	}
	if id := s.crawlerOf(a, true); id != "" {
		s.crawlerPass(id, rule, a.String(), "")
		return false
	}
	return true
}

// lastEntry is the last entry of a header that holds a list (comma-separated, or on several lines). Only the last
// maxXFF bytes are looked at, as for X-Forwarded-For.
func lastEntry(vs []string) string {
	if len(vs) == 0 {
		return ""
	}
	v := vs[len(vs)-1] // what comes before the last line is joined to it with a comma
	if len(v) > maxXFF {
		v = v[len(v)-maxXFF:]
	}
	return v[strings.LastIndexByte(v, ',')+1:]
}

// ResolveClient applies the proxy trust boundary. ip is the address rules apply to; scope is valid when ip may be a
// shared intermediary (undeclared proxy/CDN): quarantine then covers only that forwarded client.
func (s *Shield) ResolveClient(r *http.Request) (ip, scope netip.Addr) {
	peer, _ := parseIP(r.RemoteAddr)
	if !s.TrustProxy {
		return peer, netip.Addr{}
	}
	peerTrusted := (s.trustedProxies != nil && s.trustedProxies.has(peer)) || (s.trustPrivatePeers && isProtected(peer))
	xff := headerTail(r.Header.Values("X-Forwarded-For"), maxXFF)
	var hdr netip.Addr
	if s.clientIPHeader != "" {
		// When the header holds several values (a second header line, or a proxy that appends), the last one is the one
		// the nearest proxy wrote; anything before it came with the request.
		hdr, _ = parseIP(lastEntry(r.Header.Values(s.clientIPHeader)))
		// With proxy ranges declared, a value that names one of those proxies is not the client: a proxy that appends to
		// the header wrote it. The client is the right-most value that is none of them; when there is none, the header
		// counts as absent.
		if hdr.IsValid() && s.trustedProxies != nil && s.trustedProxies.size() > 0 && s.trustedProxies.has(hdr) {
			hdr = netip.Addr{}
			rest := headerTail(r.Header.Values(s.clientIPHeader), maxXFF)
			for n := 0; rest != "" && n < 17; n++ {
				i := strings.LastIndexByte(rest, ',')
				c, ok := parseIP(rest[i+1:])
				if i < 0 {
					rest = ""
				} else {
					rest = rest[:i]
				}
				if !ok {
					break // a value that is no address: what is left of it says nothing
				}
				if !s.trustedProxies.has(c) {
					hdr = c
					break
				}
			}
			s.logOnce("warn", "header_proxy", "The last value of "+s.clientIPHeader+" was the address of one of the proxies declared in TrustedProxies, so the header names the proxies a request passed, not only the client. The right-most value that is not a declared proxy is taken as the client. Name a header that the first proxy sets to the client address alone if there is one.")
		}
	}
	if !peerTrusted {
		// Direct client, or a proxy we were not told about. Forwarded values are claims, never identities.
		claimed := hdr
		if !claimed.IsValid() && xff != "" {
			claimed, _ = parseIP(xff[strings.LastIndexByte(xff, ',')+1:])
		}
		if claimed.IsValid() && claimed != peer {
			s.noteProxy(peer, claimed)
			// Declared topology: this peer is not one of the operator's proxies, so its headers are ignored outright.
			if !s.explicitProxy() {
				return peer, claimed
			}
		}
		return peer, netip.Addr{}
	}
	if hdr.IsValid() {
		// With proxy ranges declared, the client header counts only when the hop that handed it to our own (private)
		// infrastructure is inside those ranges. Otherwise anyone who can reach the load balancer directly could name
		// an arbitrary victim in the header. Without ranges, the header is taken from any trusted peer: only safe when
		// the proxy overwrites it and the app is reachable through that proxy alone.
		if s.trustedProxies == nil || s.trustedProxies.size() == 0 {
			return hdr, netip.Addr{}
		}
		var edge netip.Addr
		if peer.IsValid() && !isProtected(peer) {
			edge = peer
		}
		rest := xff
		for n := 0; !edge.IsValid() && rest != "" && n < 16; n++ {
			i := strings.LastIndexByte(rest, ',')
			c, ok := parseIP(rest[i+1:])
			if i < 0 {
				rest = ""
			} else {
				rest = rest[:i]
			}
			if ok && !isProtected(c) {
				edge = c
			}
		}
		if edge.IsValid() && s.trustedProxies.has(edge) {
			return hdr, netip.Addr{}
		}
		s.logOnce("warn", "header_untrusted_hop", "A request carried "+s.clientIPHeader+" but did not arrive through a declared proxy range; the header was ignored for it. If this is your CDN, its ranges are missing from TrustedProxies; if not, someone is reaching the origin directly — restrict the origin to the CDN ranges.")
	}
	if xff == "" {
		return peer, netip.Addr{}
	}
	if !s.explicitProxy() {
		// Undeclared topology. Only the right-most entry was certainly appended by the proxy that connected to us; it is
		// the address rules apply to, even when it is private (behind SNAT a proxy appends a private address, and
		// skipping it would promote the client-written entry to its left to an attested one). If another entry precedes
		// it, the right-most address may itself be a CDN edge, so the preceding entry narrows the scope.
		var last, prev netip.Addr
		rest := xff
		for n := 0; rest != "" && n < 32; n++ {
			i := strings.LastIndexByte(rest, ',')
			piece := rest[i+1:]
			if i < 0 {
				rest = ""
			} else {
				rest = rest[:i]
			}
			c, ok := parseIP(piece)
			if !ok {
				continue
			}
			if !last.IsValid() {
				last = c
			} else {
				prev = c
				break
			}
		}
		if !last.IsValid() {
			return peer, netip.Addr{}
		}
		if prev.IsValid() && prev != last {
			s.obsChain.Add(1)
			s.logOnce("info", "xff_chain", "X-Forwarded-For shows more than one hop. Until TrustedProxies / TrustProxyHops is set, IP quarantine is scoped to each forwarded client so users behind a shared proxy or CDN edge are never locked out together. If the extra hops are your own private-address proxies that each append the address they saw, declare TrustedProxies: []string{\"private\"}. Run `npx redme-shield doctor` for the exact setting.")
			return last, prev
		}
		if !s.obsDone.Load() {
			s.observeSingleHop(last, r)
		}
		return last, netip.Addr{}
	}
	var parts []netip.Addr
	for _, p := range strings.Split(xff, ",") {
		if c, ok := parseIP(p); ok {
			parts = append(parts, c)
		}
	}
	if len(parts) == 0 {
		return peer, netip.Addr{}
	}
	if s.trustedProxies != nil {
		i := len(parts) - 1
		for hops := 1; i > 0 && hops < 16 && (s.trustedProxies.has(parts[i]) || (s.trustPrivatePeers && isProtected(parts[i]))); hops++ {
			i--
		}
		return s.checkResolved(parts[i]), netip.Addr{}
	}
	hops := s.TrustProxyHops
	if hops < 1 {
		hops = 1
	}
	idx := len(parts) - hops
	if idx < 0 {
		s.logOnce("warn", "xff_short", fmt.Sprintf("X-Forwarded-For carries fewer entries than TrustProxyHops=%d; a request reached the app without passing every declared proxy. Falling back to the socket address for such requests.", hops))
		return peer, netip.Addr{}
	}
	return s.checkResolved(parts[idx]), netip.Addr{}
}

var cdnMarkerHeaders = []string{"Cf-Ray", "Cf-Connecting-Ip", "Cdn-Loop", "X-Amz-Cf-Id", "X-Vercel-Id", "Fastly-Client-Ip", "True-Client-Ip", "X-Azure-Fdid", "X-Akamai-Edgescape"}

// observeSingleHop gives advice only, never applies it. The advice is given only when nothing suggests a CDN or a
// second proxy: no multi-hop request ever, no CDN marker header ever, at least 20 different client addresses, over 10
// minutes. (Someone sending requests straight to the origin of a CDN-fronted site must not be able to talk the
// operator into TrustProxyHops=1, which would quarantine whole CDN edges.)
func (s *Shield) observeSingleHop(a netip.Addr, r *http.Request) {
	if !s.obsCDN.Load() {
		for _, h := range cdnMarkerHeaders {
			if _, ok := r.Header[h]; ok {
				s.obsCDN.Store(true)
				break
			}
		}
	}
	if s.obsDistinctN.Load() < 20 || s.obsFirst.Load() == 0 {
		s.mu.Lock()
		if s.obsFirst.Load() == 0 {
			s.obsFirst.Store(time.Now().UnixNano())
		}
		if len(s.obsDistinct) < 20 && !isProtected(a) {
			if s.obsDistinct == nil {
				s.obsDistinct = make(map[netip.Addr]struct{})
			}
			s.obsDistinct[a] = struct{}{}
			s.obsDistinctN.Store(int64(len(s.obsDistinct)))
		}
		s.mu.Unlock()
	}
	n := s.obsSingle.Add(1)
	if n&255 != 0 || n < 512 {
		return
	}
	switch {
	case s.obsCDN.Load():
		s.obsDone.Store(true)
		s.logOnce("info", "cdn_hint", "Requests carry CDN headers, so the app appears to sit behind a CDN. Do NOT set TrustProxyHops=1 here. For strict per-address quarantine declare the CDN ranges in TrustedProxies (plus \"private\" if a load balancer sits in between) together with ClientIPHeader, and let only the CDN reach the origin.")
	case s.obsChain.Load() > 0:
		s.obsDone.Store(true)
	case s.obsDistinctN.Load() >= 20 && time.Now().UnixNano()-s.obsFirst.Load() >= int64(10*time.Minute):
		s.obsDone.Store(true)
		s.logOnce("info", "proxy_hint", "Traffic so far looks like exactly one proxy in front of the app (private peer, one X-Forwarded-For entry, many different clients). ONLY IF no CDN or other proxy sits in front of that proxy, set REDME_SHIELD_TRUST_PROXY_HOPS=1 (or Options.TrustProxyHops: 1) for strict per-address quarantine; without it a prober can escape the local quarantine by adding a forged X-Forwarded-For entry. If a CDN is in front, do not set it — declare TrustedProxies + ClientIPHeader instead.")
	}
}

// explicitProxy: the operator declared the proxy topology. Only then is a forwarded address trusted outright.
func (s *Shield) explicitProxy() bool {
	return s.trustedProxies != nil || s.clientIPHeader != "" || s.explicitHops || s.TrustProxyHops > 1
}

func (s *Shield) checkResolved(a netip.Addr) netip.Addr {
	if isProtected(a) {
		s.logOnce("warn", "client_private", "The declared proxy settings resolve client addresses to private/loopback ranges, so IP rules cannot apply. TrustProxyHops is probably too high, or TrustedProxies lists an address that is not a proxy.")
	}
	return a
}

func (s *Shield) noteProxy(peer, claimed netip.Addr) {
	s.mu.Lock()
	if s.warned["untrusted_proxy"] {
		s.mu.Unlock()
		return
	}
	seen := s.proxySeen[peer]
	if seen == nil {
		if len(s.proxySeen) >= 64 {
			s.proxySeen = make(map[netip.Addr]map[netip.Addr]struct{})
		}
		seen = make(map[netip.Addr]struct{})
		s.proxySeen[peer] = seen
	}
	seen[claimed] = struct{}{}
	n := len(seen)
	if n >= 3 {
		s.proxySeen = make(map[netip.Addr]map[netip.Addr]struct{})
	}
	s.mu.Unlock()
	if n >= 3 {
		s.logOnce("warn", "untrusted_proxy", fmt.Sprintf("Requests from %s carry forwarding headers for several different clients, so it looks like a reverse proxy or CDN that is not declared. Client addresses are not trusted from it (quarantine stays scoped per forwarded client). Declare it with TrustedProxies / REDME_SHIELD_TRUSTED_PROXIES, plus ClientIPHeader if your CDN sets one.", s.shownIP(peer.String())))
	}
}

// mayAct decides whether a matched rule may act. Protected or allow-listed callers are never blocked or deceived:
// the hit is counted and reported instead.
func (s *Shield) mayAct(rule string, ip, scope netip.Addr, pl string, r *http.Request, test bool) bool {
	if test {
		return true
	}
	// Only the address established by the trust boundary (socket, or attested by a trusted proxy) can be allow-listed.
	// A forwarded *claim* (scope) never is: anyone can write an allow-listed address into a header.
	if s.allowIPs.size() > 0 && s.allowIPs.has(ip) {
		s.cAllowlisted.Add(1)
		return false
	}
	// A known crawler (by address — a forwarded claim or a User-Agent never counts) is let through and reported.
	if s.crw.on && ip.IsValid() {
		if id := s.crawlerOf(ip, true); id != "" {
			s.crawlerPass(id, rule, ip.String(), pl)
			return false
		}
	}
	if s.isProtectedFn != nil && r != nil {
		prot := func() (p bool) {
			defer func() {
				if recover() != nil {
					// A failing hook protects the caller (never block on our own doubt) — and says so, because a
					// hook that always panics would silently switch enforcement off.
					p = true
					s.logOnce("warn", "hook_error", "IsProtected panicked; the caller was treated as protected (not blocked). Fix the hook: while it panics, matched rules do not act.")
				}
			}()
			return s.isProtectedFn(r)
		}()
		if prot {
			s.cProtected.Add(1)
			p := pl
			if len(p) > 120 {
				p = p[:120]
			}
			ipStr := ""
			if ip.IsValid() {
				ipStr = ip.String()
			}
			s.notify(Event{Type: "protected_hit", Rule: rule, IP: ipStr, Path: plainPath(p)})
			// A protected caller is a real user: only the shape of the path leaves the process.
			s.autoEvent("protected_hit", ipStr, ShapePath(pl, false), "", rule)
			return false
		}
	}
	return true
}

func (s *Shield) count(rule, pl string, r *http.Request, test, enforced bool) {
	if test {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if enforced {
		s.byRule[rule]++
		return
	}
	s.cWould.Add(1)
	s.wouldByRule[rule]++
	// Heuristic only: a request that carries a session cookie or credentials is more likely a real user.
	if r != nil && (r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "") {
		s.cLikelyLegit.Add(1)
	}
	if rule == "quarantine" {
		return // follow-up requests of an already detected client would bury the paths that matter
	}
	key := pl
	if len(key) > 80 {
		key = key[:80]
	}
	if _, ok := s.topPaths[key]; ok {
		s.topPaths[key]++
	} else if len(s.topPaths) < 64 {
		s.topPaths[key] = 1
	}
}

func (s *Shield) isTest(r *http.Request) bool {
	if s.testDigest == nil {
		return false
	}
	got := r.Header.Get("X-Redme-Shield-Test")
	if got == "" || len(got) > 256 {
		return false
	}
	d := sha256.Sum256([]byte(got))
	return subtle.ConstantTimeCompare(d[:], s.testDigest) == 1
}

// MintHeadlessBypass builds a 5-minute HMAC-signed X-Redme-Shield-Bypass header ("v1.<ts>.<hmac>").
// Pass nowSec <= 0 to use the current Unix time. Never sends the raw secret on the wire.
func MintHeadlessBypass(secret string, nowSec int64) string {
	s := strings.TrimSpace(secret)
	if len(s) < 16 {
		return ""
	}
	if nowSec <= 0 {
		nowSec = time.Now().Unix()
	}
	ts := strconv.FormatInt(nowSec, 10)
	key := sha256.Sum256([]byte(s))
	m := hmac.New(sha256.New, key[:])
	m.Write([]byte("shield-bypass:" + ts))
	return "v1." + ts + "." + hex.EncodeToString(m.Sum(nil))
}

func (s *Shield) isBypass(r *http.Request) bool {
	if s.bypassDigest == nil {
		return false
	}
	got := strings.TrimSpace(r.Header.Get("X-Redme-Shield-Bypass"))
	if len(got) < 16 || len(got) > 256 {
		return false
	}
	if strings.HasPrefix(got, "v1.") {
		parts := strings.Split(got, ".")
		if len(parts) != 3 || len(parts[1]) < 9 || len(parts[1]) > 12 || len(parts[2]) != 64 {
			return false
		}
		ts, err := strconv.ParseInt(parts[1], 10, 64)
		if err != nil {
			return false
		}
		gotMac, err := hex.DecodeString(parts[2])
		if err != nil || len(gotMac) != sha256.Size {
			return false
		}
		diff := time.Now().Unix() - ts
		if diff < -300 || diff > 300 {
			return false
		}
		m := hmac.New(sha256.New, s.bypassDigest)
		m.Write([]byte("shield-bypass:" + parts[1]))
		return hmac.Equal(gotMac, m.Sum(nil))
	}
	d := sha256.Sum256([]byte(got))
	return subtle.ConstantTimeCompare(d[:], s.bypassDigest) == 1
}

// headerAll returns every line of a header as one comma-separated list (a single line is returned as is), cut to its
// first max bytes. What lies beyond them is not joined: a request with thousands of lines costs no more than one with a
// few.
func headerAll(r *http.Request, name string, max int) string {
	vs := r.Header.Values(name)
	if len(vs) <= 1 {
		return cut(r.Header.Get(name), max)
	}
	n, k := 0, 0 // n is the length of the first k lines joined
	for k < len(vs) && n < max {
		if k > 0 {
			n += 2
		}
		n += len(vs[k])
		k++
	}
	return cut(strings.Join(vs[:k], ", "), max)
}

// headerTail returns the last max bytes of the lines of a header joined with a comma, without joining what lies before
// them.
func headerTail(vs []string, max int) string {
	if len(vs) == 0 {
		return ""
	}
	n, i := 0, len(vs) // n is the length of the lines from i on, joined
	for i > 0 && n < max {
		i--
		n += len(vs[i])
		if i < len(vs)-1 {
			n++
		}
	}
	j := strings.Join(vs[i:], ",")
	if len(j) > max {
		j = j[len(j)-max:]
	}
	return j
}

var pathWordRx = regexp.MustCompile(`^\.?[a-z][a-z0-9._-]{0,23}$`)

// ShapePath describes what a path looks like without what it says. Segments that read like a dictionary word of a URL
// scheme ("wp-login.php", ".env", "api") are kept — that is what attack probes consist of; anything else (tokens, ids,
// e-mail addresses, file names, non-ASCII text) becomes "~<length>". With words=false every segment does.
func ShapePath(path string, words bool) string {
	if path == "" {
		path = "/"
	}
	segs := strings.Split(cut(path, 512), "/")
	if len(segs) > 12 {
		segs = segs[:12]
	}
	for k, seg := range segs {
		if seg == "" {
			continue
		}
		digits := 0
		for i := 0; i < len(seg); i++ {
			if seg[i] >= '0' && seg[i] <= '9' {
				digits++
			}
		}
		if !(words && digits <= 3 && pathWordRx.MatchString(seg)) {
			segs[k] = "~" + strconv.Itoa(len([]rune(seg)))
		}
	}
	out := cut(strings.Join(segs, "/"), 180)
	if out == "" {
		return "/"
	}
	return out
}

func cut(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// decoyWorld holds the made-up facts every decoy of this installation agrees on: the name of the database host, its
// user and database, where the repository lives, who deploys, the branch, and the moment the repository was cloned.
// They are derived from the seed, so a client that reads several decoys finds the same server behind all of them, on
// every worker and after a restart.
type decoyWorld struct {
	words  []string
	t0     int64
	commit string
}

func (s *Shield) decoyWorld() *decoyWorld {
	s.worldOnce.Do(func() {
		w := &s.world
		for i, list := range decoyWorldLists {
			n, _ := strconv.ParseUint(s.h("w|" + strconv.Itoa(i))[:2], 16, 64)
			w.words = append(w.words, list[int(n)%len(list)])
		}
		t, _ := strconv.ParseUint(s.h("w|t")[:6], 16, 64)
		w.t0 = 1_700_000_000 + int64(t%34_560_000)
		w.commit = s.h("h|#git")[:40]
	})
	return &s.world
}

func (s *Shield) renderDecoy(kind, ip, path string, link *mazeState, addr netip.Addr) decision {
	k := kind
	if _, ok := decoyKinds[k]; !ok {
		if k = legacyKinds[kind]; k == "" {
			k = "env"
		}
	}
	dk := decoyKinds[k]
	w := s.decoyWorld()
	// One form per kind, and one secret per kind and requester: a copy of a file ("/.env.bak" beside "/.env") reads
	// like the file, and the password of the database is the same wherever a decoy names it.
	vi, _ := strconv.ParseUint(s.h("tpl|" + k)[:2], 16, 64)
	body := dk.variants[int(vi)%len(dk.variants)]
	// The files of a clone carry its date; any other file was changed later, at a time that is its own.
	at := w.t0
	if !strings.HasPrefix(k, "git_") {
		lmv, _ := strconv.ParseUint(s.h("lm|" + path)[:6], 16, 64)
		at += 3600 + int64(lmv%7_772_400)
	}
	put := func(mark string, value func() string) {
		if strings.Contains(body, mark) {
			body = strings.ReplaceAll(body, mark, value())
		}
	}
	put("{T2}", func() string { return s.token(ip, "#"+k+"2") })
	put("{T}", func() string { return s.token(ip, "#"+k) })
	put("{P}", func() string { return s.token(ip, "#db") })
	put("{G}", func() string { return s.token(ip, "#git") })
	if strings.Contains(body, "{") {
		put("{B}", func() string { return base64.StdEncoding.EncodeToString([]byte(w.words[5] + ":" + s.token(ip, "#"+k))) })
		put("{H}", func() string { return w.commit })
		for i := range w.words {
			word := w.words[i]
			put("{W"+strconv.Itoa(i)+"}", func() string { return word })
		}
		put("{TS}", func() string { return strconv.FormatInt(w.t0, 10) })
		put("{DT}", func() string { return time.Unix(at, 0).UTC().Format("2006-01-02 15:04:05") })
		// Last, so that nothing in the operator's notice is taken for a placeholder.
		put("{N}", func() string {
			if s.decoyNotice != "" && noticePrefix[k] != "" {
				return noticePrefix[k] + s.decoyNotice + "\n"
			}
			return ""
		})
	}
	// The link goes only to an address that is in the quarantine at this moment.
	if link != nil && mazeDecoyLink[k] != "" && s.heldLocally(addr) {
		body += s.mazeLink(link, k, ip, path)
	}
	// Served the way a static file is: a validator made from the body and a modification date (the same on every
	// request and on every instance that shares the seed). "private" keeps shared caches and CDNs from storing it.
	lm := time.Unix(at, 0).UTC().Format(http.TimeFormat)
	etag := fmt.Sprintf("\"%x-%s\"", len(body), s.h("e|" + body)[:16])
	return decision{code: http.StatusOK, ct: dk.contentType, body: []byte(body), hdr: [][2]string{{"ETag", etag}, {"Last-Modified", lm}, {"Cache-Control", "private, no-cache"}, {"X-Robots-Tag", "noindex, nofollow"}}}
}

// decoyHeld reports whether a GET or HEAD request for a decoy says it already holds this very file: its If-None-Match
// names the validator (in a list, or as a weak one, or `*`), or, without If-None-Match, its If-Modified-Since is the
// date of the file as it was sent. A static file server answers such a request with 304.
func decoyHeld(r *http.Request, etag, lastModified string) bool {
	if etag == "" || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
		return false
	}
	if inm := strings.Join(r.Header.Values("If-None-Match"), ", "); inm != "" {
		if len(inm) > 1024 {
			return false
		}
		for i, part := range strings.SplitN(inm, ",", 17) {
			if i >= 16 {
				break
			}
			v := strings.TrimSpace(part)
			if v == "*" {
				return true
			}
			v = strings.TrimPrefix(v, "W/")
			if v == etag {
				return true
			}
		}
		return false
	}
	ims := r.Header.Get("If-Modified-Since")
	return ims != "" && strings.TrimSpace(ims) == lastModified
}

// watchLine is one report about a path the rule server asked to look at.
type watchLine struct {
	TS          int64  `json:"ts"`
	N           int    `json:"n"`
	IP          string `json:"ip"`
	Stage       string `json:"stage"`
	Method      string `json:"method"`
	Path        string `json:"path"`
	CV          bool   `json:"cv"`
	StatusClass string `json:"status_class"`
	StatusCode  int    `json:"status_code"`
	UA          string `json:"ua"`
	HdrSig      string `json:"hdr_sig,omitempty"`
}

// recordWatch notes what the application answered on a path the rule server asked to look at: the path as the server
// wrote it (never as it was requested), whether the request differed from it in letter case, the method and the class
// of the status. One line per address, method, path and class a minute, at most 64 lines waiting. An installation
// that sends no path words (TelemetryPaths "shape") sends none of these.
func (s *Shield) recordWatch(dec decision, r *http.Request, status int, ip netip.Addr) {
	if !s.cloudEnabled || !s.pathWords || !ip.IsValid() || isProtected(ip) {
		return
	}
	cls, code := "other", 500
	switch {
	case status >= 200 && status < 300:
		cls, code = "2xx", 200
	case status >= 300 && status < 400:
		cls, code = "3xx", 300
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		cls, code = "auth", 401
	case status == http.StatusNotFound:
		cls, code = "404", 404
	}
	now := time.Now().Unix()
	m := cut(strings.ToUpper(r.Method), 10)
	if m == "" {
		m = "GET"
	}
	cv := "0"
	if dec.cv {
		cv = "1"
	}
	ipStr := ip.String()
	key := strconv.FormatInt(now/60, 10) + "|" + ipStr + "|" + m + "|" + dec.watch + "|" + cls + "|" + cv
	s.watchMu.Lock()
	defer s.watchMu.Unlock()
	if cur := s.watchLines[key]; cur != nil {
		cur.N++
		return
	}
	if len(s.watchOrder) >= 64 {
		s.tailoredDropped.Add(1)
		return
	}
	if s.watchLines == nil {
		s.watchLines = map[string]*watchLine{}
	}
	s.tailoredObserved.Add(1)
	s.watchLines[key] = &watchLine{TS: now, N: 1, IP: ipStr, Stage: "decoy_observe", Method: m, Path: dec.watch, CV: dec.cv, StatusClass: cls, StatusCode: code,
		UA: cut(headerAll(r, "User-Agent", maxUA), 180), HdrSig: headerShape(r.Header)}
	s.watchOrder = append(s.watchOrder, key)
}

// flushWatch sends the waiting reports about watched paths to the rule server. A failure does not change the state of
// the connection, and what could not be sent is not kept.
func (s *Shield) flushWatch() int {
	s.watchMu.Lock()
	items := make([]*watchLine, 0, len(s.watchOrder))
	for _, k := range s.watchOrder {
		items = append(items, s.watchLines[k])
	}
	s.watchLines, s.watchOrder = nil, nil
	s.watchMu.Unlock()
	if len(items) == 0 || !s.cloudEnabled || !s.cloudReady() {
		return 0
	}
	body, err := json.Marshal(map[string]any{"items": items})
	if err != nil {
		return 0
	}
	if _, _, _, err := s.signedCallX(http.MethodPost, "/v1/probes", body, "", false, false, false, true); err != nil {
		return 0
	}
	return len(items)
}

// shownIP is an address as events, Stats().Recent and log lines show it: with its last part masked when MaskIPs is on.
func (s *Shield) shownIP(ip string) string {
	if s.maskIPs && ip != "" {
		if i := strings.LastIndexByte(ip, '.'); i >= 0 && !strings.Contains(ip, ":") {
			return ip[:i] + ".x"
		} else if parts := strings.Split(ip, ":"); len(parts) > 3 {
			return strings.Join(parts[:3], ":") + "::x"
		}
	}
	return ip
}

// plainPath is a path as OnEvent and Stats().Recent show it: every control character (0x00-0x1F, 0x7F) is a `?`. A
// path without one is returned as it is.
func plainPath(p string) string {
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 || p[i] == 0x7f {
			b := []byte(p)
			for j := i; j < len(b); j++ {
				if b[j] < 0x20 || b[j] == 0x7f {
					b[j] = '?'
				}
			}
			return string(b)
		}
	}
	return p
}

// seen records what happened, for the operator: bounded callbacks, a ring of recent detections and one summary line
// a minute.
func (s *Shield) seen(typ, ip, path, rule string) {
	shown := s.shownIP(ip)
	path = plainPath(path)
	notify := false
	s.mu.Lock()
	v := &s.vis
	if typ != "refused" {
		if len(s.recent) >= 20 {
			s.recent = s.recent[1:]
		}
		s.recent = append(s.recent, Detection{At: time.Now().UTC().Format("2006-01-02T15:04:05Z"), Type: typ, IP: shown, Path: cut(path, 120), Rule: rule})
		now := time.Now()
		tok, ref, limit, every := &v.tokens, &v.refill, 30.0, 2.0
		if typ == "canary_trip" {
			tok, ref, limit, every = &v.cTokens, &v.cRefill, 10.0, 6.0
		} else if typ == "quarantine" {
			tok, ref, limit, every = &v.qTokens, &v.qRefill, 10.0, 6.0
		}
		*tok += now.Sub(*ref).Seconds() / every
		if *tok > limit {
			*tok = limit
		}
		*ref = now
		if *tok >= 1 {
			*tok--
			notify = true
		} else {
			s.cSuppressed.Add(1)
		}
	}
	switch typ {
	case "quarantine":
		if len(v.quarantined) < 5 {
			v.quarantined = append(v.quarantined, shown)
		}
		v.qn++
	case "decoy_hit":
		v.decoy++
	case "canary_trip":
		v.canary++
	case "canary_seen":
		v.seen++
	case "scanner_ua":
		v.scanner++
	case "burst":
		v.burst++
	default:
		v.refused++
	}
	if v.timer == nil && !s.quiet {
		v.timer = time.AfterFunc(time.Minute, s.flushSummary)
	}
	s.mu.Unlock()
	if notify {
		s.notify(Event{Type: typ, IP: shown, Path: cut(path, 120), Rule: rule})
	}
}

func (s *Shield) flushSummary() {
	s.mu.Lock()
	v := &s.vis
	v.timer = nil
	if v.qn+v.decoy+v.canary+v.seen+v.scanner+v.scannerReq+v.burst+v.refused+v.crawler == 0 {
		s.mu.Unlock()
		return
	}
	var parts []string
	if v.qn > 0 {
		more := ""
		if v.qn > len(v.quarantined) {
			more = ", …"
		}
		verb := "quarantined"
		if s.Mode == "observe" {
			verb = "would have been quarantined"
		}
		parts = append(parts, fmt.Sprintf("%d address(es) %s (%s%s)", v.qn, verb, strings.Join(v.quarantined, ", "), more))
	}
	if v.decoy > 0 {
		parts = append(parts, fmt.Sprintf("%d decoy hit(s)", v.decoy))
	}
	if v.canary > 0 {
		parts = append(parts, fmt.Sprintf("%d canary replay(s)", v.canary))
	}
	if v.seen > 0 {
		parts = append(parts, fmt.Sprintf("%d request(s) carrying a canary in a URL, cookie or other non-credential place (refused, not quarantined)", v.seen))
	}
	if v.scannerReq > 0 {
		parts = append(parts, fmt.Sprintf("%d request(s) with a scanner User-Agent (%d address(es) first seen this minute)", v.scannerReq, v.scanner))
	}
	if v.burst > 0 {
		parts = append(parts, fmt.Sprintf("%d address(es) with a 404/401 burst", v.burst))
	}
	if v.refused > 0 {
		parts = append(parts, fmt.Sprintf("%d request(s) refused", v.refused))
	}
	if v.crawler > 0 {
		parts = append(parts, fmt.Sprintf("%d request(s) from known crawler addresses matched a rule and were let through", v.crawler))
	}
	*v = visState{tokens: v.tokens, refill: v.refill, cTokens: v.cTokens, cRefill: v.cRefill, qTokens: v.qTokens, qRefill: v.qRefill, crTokens: v.crTokens, crRefill: v.crRefill}
	s.mu.Unlock()
	line := "last minute: " + strings.Join(parts, ", ")
	if s.Mode == "observe" {
		line += " (observe mode: nothing was refused)"
	}
	defer func() { _ = recover() }()
	if s.logger != nil {
		s.logger("info", "[redme-shield] "+line+".")
	} else {
		fmt.Fprintln(os.Stderr, "[redme-shield] "+line+".")
	}
}

// noteStatus counts 404 / 401 answers per address. Default: observe and report. Quarantine is opt-in
// (Options.Burst = "quarantine"), because a shared address or a page with broken asset links can produce the same
// pattern.
func (s *Shield) noteStatus(status int, ip, scope netip.Addr, path string, browser bool) {
	if (status != http.StatusNotFound && status != http.StatusUnauthorized) || s.burstMode == "off" || isProtected(ip) {
		return
	}
	now := time.Now()
	bk := qKey(ip) // counted the way a quarantine names the client
	s.mu.Lock()
	b := s.bursts[bk]
	if b == nil || now.Sub(b.t) > time.Minute {
		if b == nil && len(s.bursts) >= 4096 {
			for k := range s.bursts {
				delete(s.bursts, k)
				break
			}
		}
		b = &burstState{t: now}
		s.bursts[bk] = b
	}
	b.n++
	fire := b.n >= s.burstLimit && !b.told
	if fire {
		b.told = true
	}
	// A request a browser assembled is counted and reported, and leads to no quarantine: a page on another site can
	// make a visitor's browser ask for any number of paths that do not exist.
	if !browser {
		b.tool++
	}
	hold := s.burstMode == "quarantine" && b.tool >= s.burstLimit && !b.held
	if hold {
		b.held = true
	}
	s.mu.Unlock()
	if !fire && !hold {
		return
	}
	if id := s.crawlerOf(ip, true); id != "" {
		s.crawlerPass(id, "burst", ip.String(), path)
		return
	}
	if fire {
		s.cBursts.Add(1)
		s.seen("burst", ip.String(), path, "burst")
	}
	if hold && s.Mode == "enforce" && !(s.allowIPs.size() > 0 && s.allowIPs.has(ip)) {
		if s.quarantineAddr(ip, scope, s.quarantineTTL) {
			s.seen("quarantine", ip.String(), path, "burst")
		}
	}
}

// statusWriter lets the middleware see the status code the application answered with. It keeps the optional
// interfaces applications rely on (http.Flusher, http.Hijacker, http.Pusher) and supports http.ResponseController.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *statusWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := w.ResponseWriter.(http.Hijacker); ok {
		return h.Hijack()
	}
	return nil, nil, http.ErrNotSupported
}

func (w *statusWriter) Push(target string, opts *http.PushOptions) error {
	if p, ok := w.ResponseWriter.(http.Pusher); ok {
		return p.Push(target, opts)
	}
	return http.ErrNotSupported
}

func (w *statusWriter) ReadFrom(r io.Reader) (int64, error) {
	if rf, ok := w.ResponseWriter.(io.ReaderFrom); ok {
		return rf.ReadFrom(r)
	}
	return io.Copy(struct{ io.Writer }{w.ResponseWriter}, r)
}

// unsettledPath: the (lower-cased) path holds a `/.` or `/..` segment (also one that goes on with `;`, as in `/..;/`),
// `//`, a backslash, a control character, or an encoded `/`, `\`, `.` or control character (%2f, %5c, %2e, %00-%1f,
// %7f): what a server behind the application makes of it need not be what the prefix says. A path longer than the
// engine looks at is unsettled as well; that is asked before it is cut (see exemptPath).
func unsettledPath(pl string) bool {
	n := len(pl)
	for i := 0; i < n; i++ {
		c := pl[i]
		if c < 0x20 || c == 0x7f {
			return true
		}
		switch c {
		case '\\':
			return true
		case '/':
			if i+1 >= n {
				return false
			}
			switch pl[i+1] {
			case '/':
				return true
			case '.':
				j := i + 2
				if j == n || pl[j] == '/' || pl[j] == ';' {
					return true
				}
				if pl[j] == '.' && (j+1 == n || pl[j+1] == '/' || pl[j+1] == ';') {
					return true
				}
			}
		case '%':
			if i+2 < n {
				c, d := pl[i+1], pl[i+2]
				if (c == '2' && (d == 'f' || d == 'e')) || (c == '5' && d == 'c') || (c == '7' && d == 'f') {
					return true
				}
				if (c == '0' || c == '1') && isHexDigit(d) {
					return true
				}
			}
		}
	}
	return false
}

// exemptPath: a path may be exempt by its prefix only when it is no longer than the engine looks at and is settled.
// raw is the path as it came, pl its lower-cased first maxPath bytes.
func exemptPath(raw, pl string) bool {
	return len(raw) <= maxPath && !unsettledPath(pl)
}

// decide returns (status, contentType, body); status 0 means "pass to the application".
// canaryUsed: what a canary that came back leads to (see findCanary for the places). It returns true when the request
// is one to refuse: the canary stood in a credential header, a URL or another header, and the caller is not exempt.
func (s *Shield) canaryUsed(nonce, where string, ip, scope netip.Addr, ipStr, uaKey string, narrow int8, pl, ua string, r *http.Request, test bool) bool {
	if where == "cookie" {
		if !test && s.mayAct("canary", ip, scope, pl, r, test) {
			s.cCanarySeen.Add(1)
			s.seen("canary_seen", ipStr, pl, "cookie")
		}
		return false
	}
	if !s.mayAct("canary", ip, scope, pl, r, test) {
		return false
	}
	if test {
		return true
	}
	s.mu.RLock()
	issued := s.issued[cut(nonce, 12)]
	s.mu.RUnlock()
	// With the `chain` section in force a report also says which address the canary had been given to (its
	// mark, never the address), what kind of canary it is, and the call-back host if the request names one.
	tag := ""
	if len(nonce) >= 13 {
		tag = nonce[12:13]
	}
	// A planted canary was given to nobody: it names itself (the label the operator chose), never an address.
	planted := ""
	if tag == "t" {
		planted = "planted:?"
		if len(nonce) > 13 {
			planted = "planted:" + nonce[13:]
		}
	}
	var tie map[string]any
	if s.chain.Load() != nil {
		tie = map[string]any{}
		orig := ""
		if tag == "o" || tag == "p" || tag == "z" {
			orig = nonce[:8]
		} else if issued != "" {
			orig = s.orig(issued)
		}
		if orig != "" {
			tie["orig"] = orig
			tie["kind"] = "decoy"
			if tag == "d" || tag == "p" {
				tie["kind"] = "dlp"
			} else if tag == "z" {
				tie["kind"] = "maze"
			}
		}
		if cb := s.callback(pl, r.URL.RawQuery); cb != nil {
			tie["cb"] = cb
		}
	}
	if where == "credential" {
		if s.quarantineKey(ip, scope, uaKey, s.quarantineTTL*2) {
			s.seen("quarantine", ipStr, pl, "canary")
		}
		rule := "canary"
		if planted != "" {
			rule = planted
		} else if issued != "" {
			if s.maskIPs {
				issued = "a requester"
			}
			rule = "issued to " + issued
		}
		s.seen("canary_trip", ipStr, pl, rule)
		trap := ""
		if tag == "d" || tag == "p" { // the canary is one that replaced a value in a response of this application
			trap = "dlp"
		} else if tag == "t" { // one the operator planted (its label stays here: it is in the local event only)
			trap = "planted"
		}
		s.autoEventE("canary_trip", ipStr, ShapePath(pl, s.pathWords), cut(ua, 160), narrow, trap, tie)
		return true
	}
	// Not proof that this caller is the one who took the canary: refuse this request, quarantine nobody.
	s.cCanarySeen.Add(1)
	if planted != "" {
		s.seen("canary_seen", ipStr, pl, where+" ("+planted+")")
	} else {
		s.seen("canary_seen", ipStr, pl, where)
	}
	if where == "browser" {
		// A canary in a credential header of a request a browser assembled: reported with that mark, and
		// without what ties addresses together (a visitor is not part of anything).
		if s.cloudEnabled {
			extra := map[string]any{"where": "browser", "browser": true}
			if sig := headerShape(r.Header); sig != "" {
				extra["hdr_sig"] = sig
			}
			trap := ""
			if tag == "d" || tag == "p" {
				trap = "dlp"
			} else if tag == "t" {
				trap = "planted"
			}
			s.autoEventE("canary_seen", ipStr, ShapePath(pl, s.pathWords), cut(ua, 160), 2, trap, extra)
		}
	} else if where != "body" && tie["orig"] != nil && !sentByBrowser(r, true) {
		// Otherwise reported to the rule server only when it ties two addresses together and no browser
		// assembled the request (a page can make a visitor's browser send a canary).
		tie["where"] = where
		s.autoEventE("canary_seen", ipStr, ShapePath(pl, s.pathWords), "", narrow, "", tie)
	}
	return true
}

// IsDecoyCredential is for the one place the engine cannot look into: a request body. Call it where your application
// has just refused a credential (a login, a token check):
//
//	if shield.IsDecoyCredential(password, r) { ... }
//
// It answers whether the value holds a canary of this installation (one from a decoy, or one you planted). With the
// request as second argument, the caller is treated as if the value had arrived in a credential header: a tool's
// address is quarantined and reported; a request a browser assembled is reported only, because a page on another site
// can make a visitor's browser submit a form. A request the server received is judged as it is, however few headers
// it carries; only for a request value put together by hand (no header, no request line, no host, no length)
// the use is reported and nobody is quarantined. With a nil request nothing happens besides the answer. It never
// panics.
func (s *Shield) IsDecoyCredential(value string, r *http.Request) (found bool) {
	defer func() {
		if recover() != nil {
			found = false
		}
	}()
	if len(value) < 37 {
		return false
	}
	b := canaryBudget{n: canaryMaxChecks, w: canaryMaxPrefixes, split: true}
	hit := s.canaryScan(cut(value, maxAuth), &b)
	if hit == "" {
		return false
	}
	found = true
	if r == nil || r.URL == nil || s.Disabled {
		return true
	}
	ip, scope := s.ResolveClient(r)
	if !ip.IsValid() {
		return true
	}
	pl := strings.ToLower(cut(r.URL.Path, maxPath))
	ua := headerAll(r, "User-Agent", maxUA)
	uaKey := ""
	if s.uaScope && ua != "" && !(scope.IsValid() && scope != ip) {
		uaKey = "ua~" + s.h("ua|" + ua)[:10]
	}
	narrow := int8(1)
	if uaKey != "" || (scope.IsValid() && scope != ip) {
		narrow = 2
	}
	test := s.testDigest != nil && s.isTest(r)
	where := "credential"
	if len(r.Header) == 0 && r.RequestURI == "" && r.Host == "" && r.ContentLength == 0 && len(r.TransferEncoding) == 0 {
		// "body": a request put together by hand, with nothing of a received one in it, says nothing about its sender.
		// A request the server received carries its request line (and a host, a length or a transfer encoding) even
		// when no header came with it, and without a browser's markers it was sent by a tool.
		where = "body"
	} else if sentByBrowser(r, true) {
		where = "browser"
	}
	if s.canaryUsed(hit, where, ip, scope, ip.String(), uaKey, narrow, pl, ua, r, test) {
		s.count("canary", pl, r, test, s.Mode == "enforce")
	}
	return true
}

// ---- sign-up risk (see SignupRisk) ------------------------------------------------------------------------------------
//
// The same rules, in the same order, in every engine: tests/signup_vectors.json is run by all five. Text is looked at
// as ASCII characters, one at a time and without a pattern, so the work is bounded by the lengths below.
const (
	signupMaxEmail    = 320        // characters of an e-mail address that are looked at
	signupMaxText     = 200        // characters of a name or an organisation that are looked at
	signupMaxEntries  = 4096       // networks, and counters, remembered at a time; the oldest goes first
	signupWindowS     = 86400      // how long a sign-up is remembered
	signupStampS      = 6 * 3600   // a time this close to now is a stamp made for this sign-up
	signupOldStampS   = 30 * 86400 // further away than this a number of 10 or 13 digits is not read as a time
	signupMaxCounters = 4          // counters of one mailbox that are looked at
)

// Words that say what is being tested. Left out on purpose, because people and organisations are called so or write so:
// test, tester, qa, demo, hacker, exploit, pentest and its forms, and every short form that is also somebody's initials.
var signupWords = map[string]bool{"privesc": true}

// These count only with a number after them.
var signupRoles = map[string]bool{"victim": true, "attacker": true}

// Signup is what an application knows about a registration when it asks SignupRisk. Everything may be left empty.
type Signup struct {
	Email string
	Name  string
	Org   string
	IP    string // the address of the client as your application knows it (not a raw X-Forwarded-For)
}

// SignupRisk is the answer of Shield.SignupRisk.
type SignupRisk struct {
	Level   string   `json:"level"`   // "none", "review" or "high"
	Reasons []string `json:"reasons"` // never nil
}

type signupSeen struct {
	who string
	at  int64
}

type signupEntry struct {
	key  string
	seen []signupSeen // newest first
}

// signupTable remembers the latest mailboxes by network, or by counter, as keyed hashes. Guarded by signupState.mu.
type signupTable struct {
	at    map[string]*list.Element
	order list.List // of *signupEntry, newest last
}

type signupState struct {
	mu             sync.Mutex
	nets, counters signupTable
	clock          func() time.Time // nil is time.Now; the tests set it
}

// others notes that the mailbox `me` was seen under `key`, and returns how many other mailboxes were within the window
// (counted up to `keep`, the number of latest mailboxes that are kept).
func (t *signupTable) others(key, me string, now int64, keep int) int {
	if t.at == nil {
		t.at = make(map[string]*list.Element)
	}
	live := func(at int64) bool { return now-at < signupWindowS && at-now < signupWindowS }
	seen := append(make([]signupSeen, 0, keep), signupSeen{me, now})
	n := 0
	if el := t.at[key]; el != nil {
		for _, e := range el.Value.(*signupEntry).seen {
			if e.who != me && live(e.at) {
				if n++; len(seen) < keep {
					seen = append(seen, e)
				}
			}
		}
		t.order.Remove(el)
		delete(t.at, key)
	}
	for el := t.order.Front(); el != nil; el = t.order.Front() {
		old := el.Value.(*signupEntry)
		if len(t.at) < signupMaxEntries && live(old.seen[0].at) {
			break
		}
		t.order.Remove(el)
		delete(t.at, old.key)
	}
	t.at[key] = t.order.PushBack(&signupEntry{key, seen})
	return n
}

func asciiDigit(c byte) bool  { return c >= '0' && c <= '9' }
func asciiUpper(c byte) bool  { return c >= 'A' && c <= 'Z' }
func asciiLower(c byte) bool  { return c >= 'a' && c <= 'z' }
func asciiLetter(c byte) bool { return asciiUpper(c) || asciiLower(c) }

// signupText is the first `limit` characters as ASCII: a Latin letter with a mark (U+00C0 to U+023F) becomes "z", so
// that it still belongs to its word, and any other character a space. `cut` is the text those characters take up in v.
func signupText(v string, limit int) (text, cut string) {
	out := make([]byte, 0, minInt(len(v), limit))
	for i, c := range v {
		if len(out) == limit {
			return string(out), v[:i]
		}
		switch {
		case c < 0x80:
			out = append(out, byte(c))
		case c >= 0xc0 && c <= 0x23f:
			out = append(out, 'z')
		default:
			out = append(out, ' ')
		}
	}
	return string(out), v
}

// signupRuns returns every run of digits in text, whole.
func signupRuns(text string) (out []string) {
	start := -1
	for i := 0; i <= len(text); i++ {
		if i < len(text) && asciiDigit(text[i]) {
			if start < 0 {
				start = i
			}
		} else if start >= 0 {
			out = append(out, text[start:i])
			start = -1
		}
	}
	return out
}

// signupOrdinary is true for a run of 5 to 8 digits that people write for other reasons than counting: a repeated group
// (88888, 2525, 606606), a sequence (23456, 87654, 90123), a date in any common order, or a number that starts with a
// year (a student number).
func signupOrdinary(d string) bool {
	n := len(d)
	for p := 1; p <= n/2; p++ {
		if d[p:] == d[:n-p] {
			return true
		}
	}
	step := func(i int) int { return (int(d[i]) - int(d[i-1]) + 10) % 10 }
	if first := step(1); first == 1 || first == 9 {
		i := 2
		for i < n && step(i) == first {
			i++
		}
		if i == n {
			return true
		}
	}
	month := func(x string) bool { return x >= "01" && x <= "12" }
	day := func(x string) bool { return x >= "01" && x <= "31" }
	year := func(x string) bool { return x == "19" || x == "20" }
	if n == 6 {
		a, b, c := d[:2], d[2:4], d[4:]
		return month(b) && (day(c) || day(a)) || month(a) && day(b) || year(a) && month(c)
	}
	if n >= 7 && year(d[:2]) {
		return true
	}
	return n == 8 && year(d[4:6]) && (month(d[:2]) && day(d[2:4]) || day(d[:2]) && month(d[2:4]))
}

// signupPlain is the letters and digits of text only, in lower case.
func signupPlain(text string) string {
	out := make([]byte, 0, len(text))
	for i := 0; i < len(text); i++ {
		if asciiLetter(text[i]) || asciiDigit(text[i]) {
			out = append(out, text[i])
		}
	}
	return asciiToLower(string(out))
}

// asciiToLower changes A to Z only: the same in every engine.
func asciiToLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if asciiUpper(c) {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// signupEdge is what is cut off at both ends of an address: the characters U+0000 to U+0020.
func signupEdge(r rune) bool { return r <= ' ' }

// signupMailbox is one person's spellings of one mailbox (A to Z in either case, dots, +tag, spaces around it) as one
// text.
func signupMailbox(typed string) string {
	typed = strings.TrimFunc(typed, signupEdge)
	at := strings.LastIndexByte(typed, '@')
	box, _, _ := strings.Cut(typed[:at], "+")
	return asciiToLower(strings.ReplaceAll(box, ".", "") + typed[at:])
}

// signupNet is the network of an address (IPv4 /24, IPv6 /64), or "" when there is none to count by. The text may hold
// printable ASCII only, and is taken apart as in the other engines: parseIP is more lenient about brackets.
func signupNet(ip string) string {
	if len(ip) > 256 {
		ip = ip[:256]
	}
	ip = strings.TrimFunc(ip, signupEdge)
	for i := 0; i < len(ip); i++ {
		if ip[i] < ' ' || ip[i] > '~' {
			return ""
		}
	}
	ip, _, _ = strings.Cut(ip, ",")
	ip = strings.Trim(ip, " ")
	if end := strings.IndexByte(ip, ']'); end > 0 && ip[0] == '[' {
		ip = ip[1:end]
	} else if strings.Count(ip, ":") == 1 && strings.Contains(ip, ".") {
		ip, _, _ = strings.Cut(ip, ":")
	}
	if strings.Contains(ip, ":") {
		ip, _, _ = strings.Cut(ip, "%") // a zone identifier exists only on IPv6 addresses
		for _, g := range strings.Split(ip, ":") {
			if len(g) > 4 && !strings.Contains(g, ".") {
				return "" // netip of older Go versions takes a group of five digits (02001:db8::1)
			}
		}
	}
	a, err := netip.ParseAddr(ip)
	if a = a.Unmap(); err != nil || isProtected(a) {
		return ""
	}
	bits := 64
	if a.Is4() {
		bits = 24
	}
	p, _ := a.Prefix(bits)
	return p.String()
}

// signupWording adds to out what in text is test wording: "" for one of the words above, the number for a role with a
// number. A whole word counts. A word ends where the letters end, or
// where a new one starts inside them (MOSSPrivEsc is MOSS, Priv, Esc); two such parts are also read together (PrivEsc).
func signupWording(text string, out map[string]bool) {
	n := len(text)
	for i := 0; i < n; {
		if !asciiLetter(text[i]) {
			i++
			continue
		}
		cuts := []int{i}
		e := i + 1
		for ; e < n && asciiLetter(text[e]); e++ {
			if asciiUpper(text[e]) && (asciiLower(text[e-1]) || e+1 < n && asciiLower(text[e+1])) {
				cuts = append(cuts, e)
			}
		}
		cuts = append(cuts, e)
		at, number := e, ""
		if e < n && !asciiDigit(text[e]) {
			at++
		}
		if at < n && asciiDigit(text[at]) {
			number = signupRuns(text[at:])[0]
		}
		hit := func(from, to int) {
			part := asciiToLower(text[from:to])
			if signupWords[part] {
				out[""] = true
			} else if number != "" && to == e && signupRoles[part] {
				out[number] = true
			}
		}
		hit(i, e)
		for k := 0; k+1 < len(cuts); k++ {
			hit(cuts[k], cuts[k+1])
			if k+2 < len(cuts) {
				hit(cuts[k], cuts[k+2])
			}
		}
		i = e
	}
}

// SignupRisk is for your own sign-up handler: does this registration look like a script that is testing the
// application?
//
//	risk := shield.SignupRisk(redmeshield.Signup{Email: email, Name: name, Org: org, IP: ip})
//	if risk.Level == "high" { ... } // ask for more before the account can do anything
//
// It is advice and nothing else: nobody is blocked, nothing is logged, reported or sent, and the middleware never calls
// it. Use "high" to ask for more (a confirmed address, a phone number, a person who looks) and "review" as a note for
// yourself; refuse a sign-up only if you decide to. Call it once for every sign-up, after you have validated the input
// and before the account is made, with the address of the client as your application knows it (not a raw
// X-Forwarded-For).
//
// Reasons: timestamped_mailbox (the mailbox holds the current Unix time; "high" on its own), timestamped_mailbox_old (a
// time of the last or next 30 days), counter_echo (a number of the mailbox stands again in the name or the
// organisation), counter_shared (another mailbox used that number within 24 hours), test_wording (a word of security
// testing, "PrivEsc", or "Victim" with a number), address_burst (at least two other mailboxes from the same IPv4 /24 or
// IPv6 /64 within 24 hours). Two reasons of different families (the mailbox, the wording, the network) make "high", one
// family makes "review"; counter_shared with nothing but address_burst stays "review". On a shared network one more
// reason is enough, so "high" also meets ordinary people: do not refuse anybody on it alone.
//
// What it remembers is kept in this process for 24 hours, at most 4,096 networks and 4,096 numbers, as keyed hashes
// only. It never panics and is safe for concurrent use; what cannot be read counts as absent.
func (s *Shield) SignupRisk(in Signup) (risk SignupRisk) {
	defer func() {
		if recover() != nil {
			risk = SignupRisk{Level: "none", Reasons: []string{}}
		}
	}()
	risk = SignupRisk{Level: "none", Reasons: []string{}}
	if s.Disabled {
		return risk
	}
	clock := s.signup.clock
	if clock == nil {
		clock = time.Now
	}
	now := clock().Unix()
	mail, typed := signupText(in.Email, signupMaxEmail)
	name, _ := signupText(in.Name, signupMaxText)
	org, _ := signupText(in.Org, signupMaxText)
	local := ""
	if at := strings.LastIndexByte(mail, '@'); at > 0 {
		local = mail[:at]
	}
	base, _, _ := strings.Cut(local, "+")

	fresh, old := false, false
	var counters []string
	box := map[string]bool{} // the numbers behind the reasons of the mailbox
	has := func(run string) bool {
		for _, c := range counters {
			if c == run {
				return true
			}
		}
		return false
	}
	for _, run := range signupRuns(local) {
		if len(run) == 10 || len(run) == 13 {
			at, _ := strconv.ParseInt(run[:10], 10, 64)
			away := now - at
			if away < 0 {
				away = -away
			}
			fresh = fresh || away <= signupStampS
			if away <= signupOldStampS {
				old = true
				box[run] = true
			}
		} else if len(run) >= 5 && len(run) <= 8 && len(counters) < signupMaxCounters && !has(run) && !signupOrdinary(run) {
			counters = append(counters, run)
		}
	}
	old = old && !fresh

	// A name that is simply the mailbox's own name (a nickname, or a form that fills it in) repeats nothing.
	ownLocal, ownBase := signupPlain(local), signupPlain(base)
	echo := false
	for _, f := range []string{name, org} {
		if p := signupPlain(f); p != ownLocal && p != ownBase {
			for _, run := range signupRuns(f) {
				if has(run) {
					echo = true
					box[run] = true
				}
			}
		}
	}

	shared, burst := false, false
	if local != "" {
		me := s.h("su|m|" + signupMailbox(typed))[:24]
		netKey := signupNet(in.IP)
		if netKey != "" {
			netKey = s.h("su|n|" + netKey)[:24]
		}
		keys := make([]string, len(counters))
		for i, c := range counters {
			keys[i] = s.h("su|c|" + c)[:24]
		}
		func() {
			s.signup.mu.Lock()
			defer s.signup.mu.Unlock()
			for i, k := range keys {
				if s.signup.counters.others(k, me, now, 2) >= 1 {
					shared = true
					box[counters[i]] = true
				}
			}
			burst = netKey != "" && s.signup.nets.others(netKey, me, now, 3) >= 2
		}()
	}
	words := map[string]bool{}
	for _, text := range []string{name, org, local} {
		signupWording(text, words)
	}
	wording := len(words) > 0

	for _, r := range []struct {
		name string
		hit  bool
	}{{"timestamped_mailbox", fresh}, {"timestamped_mailbox_old", old}, {"counter_echo", echo}, {"counter_shared", shared}, {"test_wording", wording}, {"address_burst", burst}} {
		if r.hit {
			risk.Reasons = append(risk.Reasons, r.name)
			risk.Level = "review"
		}
	}
	// Two families make high. Not a shared number and a burst alone: the same few people are behind both. And not a role
	// and the mailbox when both reasons are the same number ("victim" and its own number, repeated).
	two := false
	for w := range words {
		two = two || len(box) > 1 || len(box) == 1 && !box[w]
	}
	if fresh || two || burst && (wording || old || echo) {
		risk.Level = "high"
	}
	return risk
}

func (s *Shield) decide(r *http.Request) (decision, netip.Addr, netip.Addr) {
	written := cut(r.URL.Path, maxPath)
	pl := strings.ToLower(written)
	// A path with a `..` or `.` segment or a doubled slash is never exempt: what the application (or a server behind
	// it) makes of such a path need not lie under the exempt prefix.
	for _, ap := range s.allowPaths {
		if strings.HasPrefix(pl, ap) {
			if !exemptPath(r.URL.Path, pl) {
				break
			}
			s.cPassed.Add(1)
			s.cSkipped.Add(1)
			return decision{}, netip.Addr{}, netip.Addr{}
		}
	}
	ip, scope := s.ResolveClient(r)
	ua := headerAll(r, "User-Agent", maxUA)
	test := s.testDigest != nil && s.isTest(r)
	if test {
		s.cTests.Add(1)
	}
	enforce := s.Mode == "enforce"
	ipStr := ""
	if ip.IsValid() {
		ipStr = ip.String()
	}
	s.mu.RLock()
	L := s.lists
	s.mu.RUnlock()

	// 1. A replayed canary token: the caller is using credentials that only ever existed inside a decoy.
	uaKey := ""
	if s.uaScope && ua != "" && !(scope.IsValid() && scope != ip) {
		uaKey = "ua~" + s.h("ua|" + ua)[:10]
	}
	// Reported with a hit: whether a quarantine for this request names the address alone (1), or the address together
	// with a forwarded client or a User-Agent (2). The rule server does not share a narrowed one with other servers.
	narrow := int8(1)
	if uaKey != "" || (scope.IsValid() && scope != ip) {
		narrow = 2
	}
	if nonce, where := s.findCanary(r, pl); nonce != "" && s.canaryUsed(nonce, where, ip, scope, ipStr, uaKey, narrow, pl, ua, r, test) {
		s.count("canary", pl, r, test, enforce)
		if enforce {
			if !test {
				s.cBlocked.Add(1)
			}
			return s.forbidden, ip, scope
		}
	}

	// 1b. A follow-up page for a quarantined address that follows the link out of a decoy (see mazeGate).
	mz := s.maze.Load()
	if mz != nil && len(pl) >= len(mz.prefix)+mazeTokenLen && strings.HasPrefix(pl, mz.prefix) {
		if page := s.mazeGate(mz, r, pl, ip, scope, ipStr, narrow == 2, test, true); page.code != 0 {
			return page, ip, scope
		}
	}

	// 2. Local quarantine and the paired blocklist.
	rule := s.ipRule(ip, scope, &L, !test && !(scope.IsValid() && scope != ip))
	if rule == "" && uaKey != "" && ip.IsValid() {
		s.mu.RLock()
		exp, ok := s.uaQ[qKey(ip).String()+"|"+uaKey]
		s.mu.RUnlock()
		if ok && time.Now().Before(exp) {
			rule = "quarantine"
		}
	}
	if rule != "" && s.mayAct(rule, ip, scope, pl, r, test) {
		if rule == "fleet" {
			s.cFleetWin.Add(1)
			if enforce {
				s.cFleet.Add(1)
			}
		}
		s.count(rule, pl, r, test, enforce)
		if enforce {
			if !test {
				s.cBlocked.Add(1)
				s.seen("refused", ipStr, pl, rule)
			}
			return s.forbidden, ip, scope
		}
	}

	// 3. Paired User-Agent signatures.
	if len(L.dynUAs) > 0 && ua != "" {
		uaL := strings.ToLower(ua)
		for _, sig := range L.dynUAs {
			if strings.Contains(uaL, sig) {
				if s.mayAct("ua", ip, scope, pl, r, test) {
					s.count("ua", pl, r, test, enforce)
					if enforce {
						if !test {
							s.cBlocked.Add(1)
						}
						return s.forbidden, ip, scope
					}
				}
				break
			}
		}
	}

	// 3b. Default User-Agents of public scanning tools: observed and reported; refused only when asked to.
	if s.scannerUA != "off" && ua != "" {
		if sig := s.scannerSig(ua); sig != "" {
			{
				if !test && s.mayAct("ua", ip, scope, pl, r, test) {
					s.cScannerUA.Add(1)
					s.mu.Lock()
					s.vis.scannerReq++
					if s.vis.timer == nil && !s.quiet {
						s.vis.timer = time.AfterFunc(time.Minute, s.flushSummary)
					}
					s.mu.Unlock()
					// Reported once per address per 10 minutes (every request is counted): a scan must not use up
					// the event budget that decoy hits, quarantines and bursts need.
					now := time.Now()
					s.mu.Lock()
					last, had := s.scannerSeen[ipStr]
					report := !had || now.Sub(last) > 10*time.Minute
					if report {
						if len(s.scannerSeen) >= 1024 {
							s.scannerSeen = make(map[string]time.Time)
						}
						s.scannerSeen[ipStr] = now
					}
					s.mu.Unlock()
					if report {
						s.seen("scanner_ua", ipStr, pl, sig)
					}
					if s.scannerUA == "block" && enforce {
						s.cBlocked.Add(1)
						s.mu.Lock()
						s.byRule["ua"]++
						s.mu.Unlock()
						return s.forbidden, ip, scope
					}
				}
			}
		}
	}

	// 3c. Explicit headless browser / automation User-Agents: observed by default; refused when Options.HeadlessUA == "block".
	if s.headlessUA != "off" && ua != "" {
		if sig := s.headlessSig(ua); sig != "" {
			if !test {
				if s.bypassDigest != nil && s.isBypass(r) {
					s.cAllowlisted.Add(1)
				} else if s.mayAct("ua", ip, scope, pl, r, test) {
					s.cHeadlessUA.Add(1)
					now := time.Now()
					s.mu.Lock()
					last, had := s.headlessSeen[ipStr]
					report := !had || now.Sub(last) > 10*time.Minute
					if report {
						if len(s.headlessSeen) >= 1024 {
							s.headlessSeen = make(map[string]time.Time)
						}
						s.headlessSeen[ipStr] = now
					}
					s.mu.Unlock()
					if report {
						s.seen("headless_ua", ipStr, pl, sig)
					}
					if s.headlessUA == "block" && enforce {
						s.cBlocked.Add(1)
						s.mu.Lock()
						s.byRule["ua"]++
						s.mu.Unlock()
						return s.forbidden, ip, scope
					}
				}
			}
		}
	}

	// 4. Mirage decoys. A path the rule server asked to look at is passed on untouched, whatever else of the rule
	// server names it; a decoy path of the operator's own stays a decoy.
	var tl *tailoredEntry
	if L.tailored.byPath != nil {
		tl = L.tailored.byPath[pl]
	}
	watched, watchedCV := "", false
	if tl != nil && tl.watch != "" && s.extraDecoys[pl] == "" {
		if !test {
			watched, watchedCV = tl.watch, written != tl.watch
		}
	} else if s.MirageMode != "off" {
		kind := s.extraDecoys[pl]
		shownAs := pl
		if kind == "" && tl != nil {
			m := strings.ToUpper(r.Method)
			if m == "" {
				m = "GET"
			}
		find:
			for i := range tl.decoys {
				d := &tl.decoys[i]
				if d.cs && d.p != written {
					continue
				}
				for _, dm := range d.m {
					if dm == m {
						kind, shownAs = d.k, d.p
						break find
					}
				}
			}
		}
		if kind == "" {
			kind = L.dynDecoys[pl]
		}
		if kind == "" {
			kind = edgeDecoys[pl]
		}
		exactDecoy := kind != ""
		if kind == "" {
			for _, pref := range L.dynPrefixes {
				if strings.HasPrefix(pl, pref) {
					kind = "env"
					break
				}
			}
		}
		if kind == "" && !s.neverOff {
			// An upload names a file of the sender's own.
			if kind = neverPath(pl); kind != "" && (!neverMethod(r.Method) || neverPreviewRx.MatchString(ua) || sentByBrowser(r, true)) {
				kind = ""
			}
		}
		if kind != "" && s.mayAct("decoy", ip, scope, pl, r, test) {
			deceive := s.MirageMode == "deceive"
			if !test {
				// A request a browser assembled does not prove who wanted the file: a page on another site, or a post on
				// this one, can make a visitor's browser ask for any path (an image link is enough). Such a request gets
				// the decoy and is reported, and nobody is quarantined for it.
				viaBrowser := sentByBrowser(r, true)
				reported := narrow
				if viaBrowser {
					s.seen("decoy_hit", ipStr, pl, kind+" (browser)")
					s.cViaBrowser.Add(1)
					reported = 2
				} else {
					s.seen("decoy_hit", ipStr, pl, kind)
					if s.quarantineKey(ip, scope, uaKey, s.quarantineTTL) {
						s.seen("quarantine", ipStr, pl, "decoy")
					}
				}
				var tie map[string]any
				if cb := s.callback(pl, r.URL.RawQuery); cb != nil {
					tie = map[string]any{"cb": cb}
				}
				if viaBrowser {
					if tie == nil {
						tie = map[string]any{}
					}
					tie["browser"] = true
				}
				// The path is reported as written only when it is a decoy path itself; under a prefix rule the rest of
				// the path is whatever the caller asked for, so it is shaped like every other reported path.
				shown := ShapePath(pl, s.pathWords)
				if exactDecoy {
					shown = cut(shownAs, 120)
				}
				if s.cloudEnabled {
					if sig := headerShape(r.Header); sig != "" {
						if tie == nil {
							tie = map[string]any{}
						}
						tie["hdr_sig"] = sig
					}
				}
				s.autoEventE("decoy_hit", ipStr, shown, cut(ua, 160), reported, "", tie)
			}
			s.count("decoy", pl, r, test, deceive)
			if deceive {
				if !test {
					s.cDeceived.Add(1)
				}
				link := mz
				if test || narrow == 2 {
					link = nil
				}
				return s.renderDecoy(kind, ipStr, pl, link, ip), ip, scope
			}
		}
	}
	s.cPassed.Add(1)
	if w := s.use.win.Load(); w != nil && r.Host != "" && !w.full.Load() {
		if _, known := w.seen.Load(r.Host); !known {
			s.usageHost(w, r.Host)
		}
	}
	return decision{watch: watched, cv: watchedCV}, ip, scope
}

func (s *Shield) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.Disabled {
			next.ServeHTTP(w, r)
			return
		}
		var dec decision
		var ip, scope netip.Addr
		func() {
			// Strict fail-open: an internal fault never reaches the application's users.
			defer func() {
				if recover() != nil {
					dec = decision{}
				}
			}()
			n := s.cRequests.Add(1)
			if n&31 != 1 {
				dec, ip, scope = s.decide(r)
				return
			}
			t0 := time.Now()
			dec, ip, scope = s.decide(r)
			us := float64(time.Since(t0).Nanoseconds()) / 1000
			s.mu.Lock()
			s.samples[s.sampleN&511] = us
			s.sampleN++
			s.mu.Unlock()
		}()
		if dec.drip != nil {
			s.mazeDripWrite(w, r, dec)
			return
		}
		if dec.code != 0 {
			h := w.Header()
			etag, lastModified := "", ""
			for _, kv := range dec.hdr {
				h.Set(kv[0], kv[1])
				if kv[0] == "ETag" {
					etag = kv[1]
				} else if kv[0] == "Last-Modified" {
					lastModified = kv[1]
				}
			}
			if dec.code == http.StatusOK && decoyHeld(r, etag, lastModified) {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			h.Set("Content-Type", dec.ct)
			h.Set("Content-Length", strconv.Itoa(len(dec.body)))
			w.WriteHeader(dec.code)
			if r.Method != http.MethodHead {
				_, _ = w.Write(dec.body)
			}
			return
		}
		burst := s.burstMode != "off" && ip.IsValid()
		// A watched path: what the application answers is reported under the name the rule server gave the path.
		watched := dec.watch != "" && s.cloudEnabled && s.pathWords
		status := 0
		if eng := s.dlp.Load(); eng != nil && s.dlpWanted(eng, r) {
			ipStr := ""
			if ip.IsValid() {
				ipStr = ip.String()
			}
			dw := &dlpWriter{ResponseWriter: w, s: s, eng: eng, path: r.URL.Path, static: dlpStaticKind(r.URL.Path), ip: ipStr}
			func() {
				defer dw.finish() // also when the application panics: what was held back is written first
				next.ServeHTTP(dw, r)
			}()
			status = dw.status
		} else if !burst && !watched {
			next.ServeHTTP(w, r)
			return
		} else {
			sw := &statusWriter{ResponseWriter: w}
			next.ServeHTTP(sw, r)
			status = sw.status
		}
		if watched {
			func() {
				defer func() { _ = recover() }()
				if status == 0 {
					status = http.StatusOK // the handler wrote nothing: net/http answers 200
				}
				s.recordWatch(dec, r, status, ip)
			}()
		}
		if burst && (status == http.StatusNotFound || status == http.StatusUnauthorized) {
			func() {
				defer func() { _ = recover() }()
				s.noteStatus(status, ip, scope, r.URL.Path, sentByBrowser(r, true))
			}()
		}
	})
}

// PathCount is one row of the observe summary.
type PathCount struct {
	Path string `json:"path"`
	N    int64  `json:"n"`
}

// Stats is a snapshot for dashboards, `npx redme-shield doctor`, and the observe -> enforce decision.
type Stats struct {
	SDK        string           `json:"sdk"`
	Mode       string           `json:"mode"`
	MirageMode string           `json:"mirage_mode"`
	Disabled   bool             `json:"disabled"`
	UptimeS    int64            `json:"uptime_s"`
	Requests   int64            `json:"requests"`
	Passed     int64            `json:"passed"`
	Blocked    int64            `json:"blocked"`
	Deceived   int64            `json:"deceived"`
	ByRule     map[string]int64 `json:"by_rule"`
	Observe    struct {
		WouldBlock     int64            `json:"would_block"`
		ByRule         map[string]int64 `json:"by_rule"`
		TopPaths       []PathCount      `json:"top_paths"`
		LikelyLegit    int64            `json:"likely_legit"`
		LikelyLegitPct float64          `json:"likely_legit_pct"`
	} `json:"observe"`
	Recent           []Detection `json:"recent"`
	ScannerUA        int64       `json:"scanner_ua"`
	HeadlessUA       int64       `json:"headless_ua"`
	CanarySeen       int64       `json:"canary_seen"`
	DecoyBrowser     int64       `json:"decoy_browser"` // decoys given to a request a browser sent (nobody was quarantined for it)
	Bursts           int64       `json:"bursts"`
	SuppressedEvents int64       `json:"suppressed_events"`
	CanarySeeded     bool        `json:"canary_seeded"`
	ProtectedHits    int64       `json:"protected_hits"`
	Allowlisted      int64       `json:"allowlisted"`
	TestRequests     int64       `json:"test_requests"`
	Overhead         struct {
		Samples int     `json:"samples"`
		P50Us   float64 `json:"p50_us"`
		P99Us   float64 `json:"p99_us"`
		MaxUs   float64 `json:"max_us"`
	} `json:"overhead"`
	Quarantine struct {
		IPs    int     `json:"ips"`
		Scoped int     `json:"scoped"`
		TTLS   float64 `json:"ttl_s"`
	} `json:"quarantine"`
	// QuarantineWide: the IPv6 networks that are quarantined as a whole at this moment, a /56 each or a /48 each.
	QuarantineWide struct {
		Slash56 int `json:"56"`
		Slash48 int `json:"48"`
	} `json:"quarantine_wide"`
	// Fleet: addresses quarantined by other servers of the same workspace, and how many requests they refused here.
	Fleet struct {
		Enabled   bool  `json:"enabled"`
		Addresses int   `json:"addresses"`
		Refused   int64 `json:"refused"`
	} `json:"fleet"`
	// Maze: the follow-up pages. What is in force and how much was served.
	Maze struct {
		Enabled    bool             `json:"enabled"`
		Local      string           `json:"local"`
		Mode       string           `json:"mode"`
		Templates  int              `json:"templates"`
		Prefix     string           `json:"prefix"`
		Limits     map[string]int64 `json:"limits"`
		Served     int64            `json:"served"`
		Bytes      int64            `json:"bytes"`
		RefusedCap int64            `json:"refused_cap"`
		Observed   int64            `json:"observed"`
		Rotations  int64            `json:"rotations"`
		Active     int64            `json:"active"`
		Sessions   int              `json:"sessions"`
	} `json:"maze"`
	// Chain: the reports that tie addresses together. Whether the section is in force, and call-back hosts found.
	Chain struct {
		Enabled   bool  `json:"enabled"`
		Active    bool  `json:"active"`
		Suffixes  int   `json:"suffixes"`
		Callbacks int64 `json:"callbacks"`
	} `json:"chain"`
	// DLP: the response check. What is in force and what it found; values are never part of this.
	DLP struct {
		Enabled          bool             `json:"enabled"`
		Local            string           `json:"local"`
		Mode             string           `json:"mode"`
		Rules            int              `json:"rules"`
		EnvValues        int              `json:"env_values"`
		EnvNamesRefused  int              `json:"env_names_refused"`
		EnvNeedsNames    bool             `json:"env_needs_names"`
		EnvSwap          bool             `json:"env_swap"`
		Responses        int64            `json:"responses"`
		Hits             int64            `json:"hits"`
		Swapped          int64            `json:"swapped"`
		SwappedUntracked int64            `json:"swapped_untracked"`
		Masked           int64            `json:"masked"`
		Partial          int64            `json:"partial"`
		Skipped          map[string]int64 `json:"skipped"`
		ByClass          map[string]int64 `json:"by_class"`
	} `json:"dlp"`
	// Crawlers: what is in use, and how many requests matched a rule and were let through.
	Crawlers CrawlerStats `json:"crawlers"`
	Cloud    struct {
		Enabled             bool        `json:"enabled"`
		State               string      `json:"state"`
		ConsecutiveFailures int         `json:"consecutive_failures"`
		PausedForS          float64     `json:"paused_for_s"`
		ListsAgeS           float64     `json:"lists_age_s"`
		ListsExpired        bool        `json:"lists_expired"`
		SignedLists         bool        `json:"signed_lists"`
		ClockSkewS          int64       `json:"clock_skew_s"`
		RejectedRules       int         `json:"rejected_rules"`
		DroppedEvents       int64       `json:"dropped_events"`
		Policy              PolicyStats `json:"policy"`
		Usage               struct {
			Enabled bool  `json:"enabled"`
			Reports int64 `json:"reports"`
		} `json:"usage"`
		// Tailored: the paths the rule server tailors to this workspace. Watch and Decoys are the entries in force,
		// Rejected those dropped one by one, Observed the report lines made for watched paths.
		Tailored struct {
			Enabled  bool  `json:"enabled"`
			Watch    int   `json:"watch"`
			Decoys   int   `json:"decoys"`
			Rejected int   `json:"rejected"`
			Observed int64 `json:"observed"`
		} `json:"tailored"`
	} `json:"cloud"`
	Warnings []string `json:"warnings"`
}

func (s *Shield) Stats() Stats {
	var st Stats
	st.SDK = "go/" + SDKVersion
	st.Crawlers = s.crawlerStats()
	st.Mode, st.MirageMode, st.Disabled = s.Mode, s.MirageMode, s.Disabled
	st.UptimeS = int64(time.Since(s.started).Seconds())
	st.Requests, st.Passed, st.Blocked, st.Deceived = s.cRequests.Load(), s.cPassed.Load(), s.cBlocked.Load(), s.cDeceived.Load()
	st.ProtectedHits, st.Allowlisted, st.TestRequests = s.cProtected.Load(), s.cAllowlisted.Load(), s.cTests.Load()
	st.CanarySeen = s.cCanarySeen.Load()
	st.DecoyBrowser = s.cViaBrowser.Load()
	st.ScannerUA, st.HeadlessUA, st.Bursts, st.SuppressedEvents, st.CanarySeeded = s.cScannerUA.Load(), s.cHeadlessUA.Load(), s.cBursts.Load(), s.cSuppressed.Load(), s.seeded || s.secret != ""
	st.ByRule = make(map[string]int64)
	st.Observe.ByRule = make(map[string]int64)
	s.mu.RLock()
	for k, v := range s.byRule {
		st.ByRule[k] = v
	}
	for k, v := range s.wouldByRule {
		st.Observe.ByRule[k] = v
	}
	for p, n := range s.topPaths {
		st.Observe.TopPaths = append(st.Observe.TopPaths, PathCount{p, n})
	}
	n := s.sampleN
	if n > 512 {
		n = 512
	}
	samples := append([]float64(nil), s.samples[:n]...)
	st.Quarantine.IPs, st.Quarantine.Scoped = len(s.quarantine), len(s.scopedQ)+len(s.uaQ)
	if len(s.qWide) > 0 {
		now := time.Now()
		for p, exp := range s.qWide {
			if now.Before(exp) {
				if p.Bits() == 56 {
					st.QuarantineWide.Slash56++
				} else {
					st.QuarantineWide.Slash48++
				}
			}
		}
	}
	st.Recent = append([]Detection(nil), s.recent...)
	st.Cloud.RejectedRules = s.lists.rejected
	for c := range s.warned {
		if c != "rules_rejected" { // that one is a note, counted in Cloud.RejectedRules
			st.Warnings = append(st.Warnings, c)
		}
	}
	s.mu.RUnlock()
	sort.Strings(st.Warnings)
	sort.Slice(st.Observe.TopPaths, func(i, j int) bool { return st.Observe.TopPaths[i].N > st.Observe.TopPaths[j].N })
	if len(st.Observe.TopPaths) > 10 {
		st.Observe.TopPaths = st.Observe.TopPaths[:10]
	}
	st.Observe.WouldBlock, st.Observe.LikelyLegit = s.cWould.Load(), s.cLikelyLegit.Load()
	if st.Observe.WouldBlock > 0 {
		st.Observe.LikelyLegitPct = float64(int(float64(st.Observe.LikelyLegit)/float64(st.Observe.WouldBlock)*1000)) / 10
	}
	sort.Float64s(samples)
	st.Overhead.Samples = n
	if n > 0 {
		pick := func(p float64) float64 {
			i := int(float64(n) * p)
			if i >= n {
				i = n - 1
			}
			return samples[i]
		}
		st.Overhead.P50Us, st.Overhead.P99Us, st.Overhead.MaxUs = pick(0.5), pick(0.99), samples[n-1]
	}
	st.Quarantine.TTLS = s.quarantineTTL.Seconds()
	st.Cloud.Enabled = s.cloudEnabled
	st.Cloud.DroppedEvents = s.cDropped.Load()
	c := &s.cloud
	c.mu.Lock()
	st.Cloud.State, st.Cloud.ConsecutiveFailures = c.state, c.fails
	if d := time.Until(c.pausedUntil); d > 0 {
		st.Cloud.PausedForS = d.Seconds()
	}
	if !c.listsOK.IsZero() {
		st.Cloud.ListsAgeS = time.Since(c.listsOK).Seconds()
	}
	st.Cloud.ListsExpired, st.Cloud.SignedLists, st.Cloud.ClockSkewS = c.expired, c.signed, c.skewS
	c.mu.Unlock()
	s.mu.RLock()
	st.Fleet.Addresses = len(s.fleet)
	s.mu.RUnlock()
	st.Fleet.Enabled, st.Fleet.Refused = s.fleetOn, s.cFleet.Load()
	{
		d, c := &st.DLP, &s.dlpN
		d.Enabled, d.Local, d.Mode = s.dlpOn, s.dlpLocal, "off"
		if eng := s.dlp.Load(); eng != nil {
			d.Mode, d.Rules = eng.mode, eng.rules
		}
		if s.dlpVault != nil {
			d.EnvValues = len(s.dlpVault.values)
			d.EnvNamesRefused = s.dlpVault.refused
		}
		d.EnvNeedsNames, d.EnvSwap = s.dlpEnvAll, s.dlpEnvSwap
		d.Responses, d.Hits, d.Swapped, d.SwappedUntracked, d.Masked, d.Partial = c.scanned.Load(), c.hits.Load(), c.swapped.Load(), c.untracked.Load(), c.masked.Load(), c.partial.Load()
		d.Skipped = map[string]int64{"budget": c.skipBudget.Load(), "binary": c.skipBinary.Load(), "size": c.skipSize.Load(), "error": c.skipError.Load(), "encoded": c.skipEncoded.Load()}
		d.ByClass = map[string]int64{}
		c.mu.Lock()
		for k, v := range c.byClass {
			d.ByClass[k] = v
		}
		c.mu.Unlock()
	}
	{
		m, c := &st.Maze, &s.mz
		m.Enabled, m.Local, m.Mode, m.Limits = s.mazeOn, s.mazeLocal, "off", map[string]int64{}
		src := s.mazeLimitsLocal
		if in := s.maze.Load(); in != nil {
			m.Mode, m.Templates, m.Prefix, src = in.mode, in.templates, in.prefix, in.limits
		}
		for k, v := range src {
			m.Limits[k] = v
		}
		m.Served, m.Bytes, m.RefusedCap, m.Observed, m.Rotations, m.Active = c.served.Load(), c.bytes.Load(), c.refused.Load(), c.observed.Load(), c.rotated.Load(), c.active.Load()
		c.mu.Lock()
		m.Sessions = len(c.sess)
		c.mu.Unlock()
		st.Chain.Enabled, st.Chain.Callbacks = s.chainOn, s.cCallbacks.Load()
		if ch := s.chain.Load(); ch != nil {
			st.Chain.Active, st.Chain.Suffixes = true, len(ch.oast)
		}
	}
	st.Cloud.Policy = s.policyStats()
	st.Cloud.Usage.Enabled, st.Cloud.Usage.Reports = s.use.on, s.use.sent.Load()
	s.mu.RLock()
	tl := s.lists.tailored
	s.mu.RUnlock()
	st.Cloud.Tailored.Enabled, st.Cloud.Tailored.Watch, st.Cloud.Tailored.Decoys, st.Cloud.Tailored.Rejected = s.tailoredOn, tl.watch, tl.decoys, tl.rejected
	st.Cloud.Tailored.Observed = s.tailoredObserved.Load()
	return st
}

// ---- signed policy ---------------------------------------------------------------------------------------------------
// A paired rule server may add two keys to the rules document: `ent` (the plan of the workspace, for display) and
// `policy` (settings for optional features, one section per feature). Both are read only from a response whose
// signature was verified with the pairing secret, whatever AllowUnsignedLists says. A policy is data: numbers,
// short strings and fixed choices. Nothing in it is a pattern, a URL or code. Each section is checked in full before
// it is used, and a section that fails any check is dropped as a whole, so the feature it configures stays off.
// There is no option that relaxes these checks.
const (
	policyCap       = "p2"
	usageCap        = "usage1"
	policyMaxBytes  = 256 * 1024 // the whole policy, as compact JSON
	policyMaxDepth  = 8
	policyMaxNodes  = 50000 // values in one section
	policyMaxString = 4096  // UTF-8 bytes in one string
	policyMaxInt    = 1<<53 - 1
	fleetMax        = 2000 // addresses shared between the servers of one workspace
	fleetPerSubnet  = 64   // of them in one IPv4 /24 (the same number as the local quarantine)
	fleetMaxTTLS    = 86400
	refreshMinS     = 15
	refreshMaxS     = 300
	usageEvery      = 5 * time.Minute
	usageMaxHosts   = 64
)

var (
	policyKeyRx  = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	policyNameRx = regexp.MustCompile(`^[a-z][a-z0-9_]{0,23}$`)
)

func isOffWord(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "off", "0", "false", "no":
		return true
	}
	return false
}

// policyInt: v as a whole number in [lo, hi]. JSON has one number type, so 30 and 30.0 are the same value.
func policyInt(v any, lo, hi int64) (int64, bool) {
	f, ok := v.(float64)
	if !ok || math.IsNaN(f) || math.IsInf(f, 0) || f != math.Trunc(f) || f < float64(lo) || f > float64(hi) {
		return 0, false
	}
	return int64(f), true
}

// Control characters (C0, DEL, C1), the Unicode line and paragraph separators, the replacement character (which is
// also what invalid UTF-8 and lone surrogates decode to), or more than policyMaxString bytes.
func policyBadString(v string, text bool) bool {
	if len(v) > policyMaxString || !utf8.ValidString(v) {
		return true
	}
	for _, r := range v {
		if r < 0x20 {
			if text && (r == '\n' || r == '\t') {
				continue
			}
			return true
		}
		if (r >= 0x7f && r <= 0x9f) || r == 0x2028 || r == 0x2029 || r == 0xfffd {
			return true
		}
	}
	return false
}

// policyShapeFault returns "" when every value in a section is well formed, else a reason code. `text` allows line
// breaks and tabs in strings.
func policyShapeFault(root any, text bool) string {
	nodes := 0
	var walk func(v any, depth int) string
	walk = func(v any, depth int) string {
		nodes++
		if nodes > policyMaxNodes {
			return "too_many"
		}
		switch x := v.(type) {
		case nil, bool:
			return ""
		case float64:
			if math.IsNaN(x) || math.IsInf(x, 0) {
				return "bad_number"
			}
			return ""
		case string:
			if policyBadString(x, text) {
				return "bad_string"
			}
			return ""
		case []any:
			if depth >= policyMaxDepth {
				return "too_deep"
			}
			for _, item := range x {
				if f := walk(item, depth+1); f != "" {
					return f
				}
			}
			return ""
		case map[string]any:
			if depth >= policyMaxDepth {
				return "too_deep"
			}
			for k, item := range x {
				if !policyKeyRx.MatchString(k) {
					return "bad_key"
				}
				if f := walk(item, depth+1); f != "" {
					return f
				}
			}
			return ""
		}
		return "bad_type"
	}
	return walk(root, 0)
}

// PolicyEnt is the plan of the paired workspace as the rule server reports it. It is used for display and for the
// refresh interval, never to decide what a request gets.
type PolicyEnt struct {
	Plan     string           `json:"plan"`
	Features []string         `json:"features"`
	Limits   map[string]int64 `json:"limits"`
	Over     []string         `json:"over"`
	RefreshS int              `json:"refresh_s"` // suggested seconds between rule updates, within 15 s .. 5 min; 0 = none
}

func checkEnt(v any) (*PolicyEnt, string) {
	ent, ok := v.(map[string]any)
	if !ok {
		return nil, "bad_type"
	}
	if f := policyShapeFault(v, false); f != "" {
		return nil, f
	}
	names := func(v any, max int) []string {
		out := []string{}
		items, _ := v.([]any)
		if len(items) > max {
			items = items[:max]
		}
		for _, it := range items {
			if s, ok := it.(string); ok && policyNameRx.MatchString(s) {
				out = append(out, s)
			}
		}
		return out
	}
	e := &PolicyEnt{Features: names(ent["features"], 32), Limits: map[string]int64{}, Over: names(ent["over"], 16)}
	if p, ok := ent["plan"].(string); ok && policyNameRx.MatchString(p) {
		e.Plan = p
	}
	if lim, ok := ent["limits"].(map[string]any); ok {
		keys := make([]string, 0, len(lim))
		for k := range lim {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		if len(keys) > 16 {
			keys = keys[:16]
		}
		for _, k := range keys {
			if n, ok := policyInt(lim[k], 0, policyMaxInt); ok && policyNameRx.MatchString(k) {
				e.Limits[k] = n
			}
		}
	}
	if rs, ok := ent["refresh_s"].(float64); ok && !math.IsNaN(rs) && !math.IsInf(rs, 0) && rs > 0 {
		n := refreshMaxS
		if rs < refreshMaxS {
			n = int(rs)
		}
		if n < refreshMinS {
			n = refreshMinS
		}
		e.RefreshS = n
	}
	return e, ""
}

// FleetEntry is one address quarantined by another server of the same workspace, and the Unix time it ends.
type FleetEntry struct {
	Addr  netip.Addr
	Until int64
}

// validateFleet checks the `fleet` section. Single public addresses only: a range, a private or reserved address, a
// malformed entry, more than fleetMax entries or more than fleetPerSubnet in one IPv4 /24 rejects the whole section.
// Entries that have already ended are skipped, and an end time further away than a day is cut to a day.
func validateFleet(sec any, now int64) (any, string) {
	m, ok := sec.(map[string]any)
	if !ok {
		return nil, "bad_type"
	}
	if t, has := m["ttl_s"]; has {
		if _, ok := policyInt(t, 1, fleetMaxTTLS); !ok {
			return nil, "bad_ttl"
		}
	}
	var q []any
	if raw, has := m["q"]; has {
		if q, ok = raw.([]any); !ok {
			return nil, "bad_type"
		}
	}
	if len(q) > fleetMax {
		return nil, "too_many"
	}
	out := make([]FleetEntry, 0, len(q))
	seen := make(map[netip.Addr]struct{}, len(q))
	subnets := map[string]int{}
	for _, item := range q {
		row, ok := item.([]any)
		if !ok || len(row) != 2 {
			return nil, "bad_entry"
		}
		raw, ok := row[0].(string)
		until, ok2 := policyInt(row[1], 1, policyMaxInt)
		if !ok || !ok2 || len(raw) > 45 {
			return nil, "bad_entry"
		}
		// Exactly one address in its canonical spelling: no range, port, zone, brackets or padding.
		a, err := netip.ParseAddr(raw)
		if err != nil || a.Zone() != "" || a.Is4In6() || a.String() != raw {
			return nil, "bad_entry"
		}
		if isProtected(a) {
			return nil, "private_address"
		}
		if _, dup := seen[a]; dup {
			return nil, "bad_entry"
		}
		seen[a] = struct{}{}
		if a.Is4() {
			sub := raw[:strings.LastIndexByte(raw, '.')+1]
			subnets[sub]++
			if subnets[sub] > fleetPerSubnet {
				return nil, "subnet_cap"
			}
		}
		if until <= now {
			continue
		}
		if until > now+fleetMaxTTLS {
			until = now + fleetMaxTTLS
		}
		out = append(out, FleetEntry{Addr: a, Until: until})
	}
	return out, ""
}

// A policy section this engine can enforce. A handler is the only code that reads its section:
//
//	cap       what the engine tells the rule server it understands (sent as X-Shield-Caps);
//	enabled   the local switch. A section that is off is neither announced nor applied;
//	validate  (section, now in Unix seconds) -> (value, "") or (nil, reason): pure, and all or nothing;
//	apply     put a validated value in force;
//	clear     back to the behaviour without the section;
//	usage     optional: counters for the usage report, reset by the call (nil = nothing to report);
//	text      strings of this section may contain line breaks and tabs.
//
// A section name that is not in policySections is ignored without being looked at.
type policySection struct {
	name     string
	cap      string
	text     bool
	enabled  func(*Shield) bool
	validate func(sec any, now int64) (any, string)
	apply    func(*Shield, any)
	clear    func(*Shield)
	usage    func(*Shield) any
}

var policySections []*policySection

func init() {
	policySections = []*policySection{
		{
			name:     "fleet",
			cap:      "fleet1",
			enabled:  func(s *Shield) bool { return s.fleetOn },
			validate: validateFleet,
			apply:    func(s *Shield, v any) { s.fleetApply(v.([]FleetEntry)) },
			clear:    func(s *Shield) { s.fleetClear() },
			usage: func(s *Shield) any {
				if n := s.cFleetWin.Swap(0); n > 0 {
					return map[string]int64{"applied": n}
				}
				return nil
			},
		},
		{
			name:     "dlp",
			cap:      dlpCap,
			enabled:  func(s *Shield) bool { return s.dlpOn },
			validate: validateDLP,
			apply:    func(s *Shield, v any) { s.dlpApply(v.(*DLPSection)) },
			clear:    func(s *Shield) { s.dlp.Store(nil) },
			usage: func(s *Shield) any {
				c := &s.dlpN
				w := map[string]int64{"scanned": c.winScanned.Swap(0), "hits": c.winHits.Swap(0), "swapped": c.winSwapped.Swap(0), "skipped_budget": c.winBudget.Swap(0)}
				if w["scanned"] == 0 && w["hits"] == 0 {
					return nil
				}
				return w
			},
		},
		{
			name:     "maze",
			cap:      mazeCap,
			enabled:  func(s *Shield) bool { return s.mazeOn },
			validate: validateMaze,
			apply:    func(s *Shield, v any) { s.mazeApply(v.(*MazeSection)) },
			clear:    func(s *Shield) { s.maze.Store(nil) },
			usage: func(s *Shield) any {
				c := &s.mz
				w := map[string]int64{"served": c.winServed.Swap(0), "bytes": c.winBytes.Swap(0), "refused_cap": c.winRefused.Swap(0)}
				if w["served"] == 0 && w["refused_cap"] == 0 {
					return nil
				}
				return w
			},
		},
		{
			name:     "chain",
			cap:      chainCap,
			enabled:  func(s *Shield) bool { return s.chainOn },
			validate: validateChain,
			apply:    func(s *Shield, v any) { s.chain.Store(&chainState{oast: v.(*ChainSection).OAST}) },
			clear:    func(s *Shield) { s.chain.Store(nil) },
		},
	}
}

// ---- Follow-up pages for a quarantined client (the `maze` policy section) -------------------------------------------
//
// A decoy can carry one more line: a link, signed for the address that was given the decoy. When that address
// (already quarantined by then) follows the link, it gets another made-up document with more links, and so on: a
// client that keeps following them spends its requests and its time on pages that lead nowhere. That is all this
// does. It only ever answers a request that reached this server; it connects to nothing and sends nothing anywhere.
//
// Who gets such a page: a quarantined address, alone (not narrowed to a forwarded client or a User-Agent), holding
// a link this installation signed in the last 24 hours. "Quarantined" is the local quarantine of this process, or
// the link itself while it is younger than a quarantine lasts and signed for this very address: it is only ever
// put into a decoy for an address that was quarantined in the same moment, so it says that another worker with the
// same seed holds that quarantine. Known crawlers, the allow-list, IsProtected callers, private addresses and
// requests with the QA token never get a page, and a link that does not verify is passed to the application
// without a trace. Following a link quarantines nobody.
//
// It is off unless the operator switches it on (Options.Maze / REDME_SHIELD_MAZE) and the rule server sends the
// section, and a policy can only lower what the operator chose. A policy describes pages as data: a shape and a
// format from the fixed lists below, field names and field kinds. The renderers below are the only code that writes
// a page; there is no markup, script or address in a policy, and a link in a page can only point back into these
// pages. Every limit has a fixed maximum here (mazeLimits); over a limit the answer is the ordinary refusal.
const (
	mazeCap          = "maze1"
	chainCap         = "chain1"
	mazeTplMax       = 64
	mazeFieldsMax    = 24
	mazeWordsMax     = 512
	mazeCentralMax   = 32
	mazeSectionBytes = 64 * 1024
	mazeStartsPerS   = 100 // pages per process per second, whatever the minute limit says
	mazeTokenLen     = 47
	mazeTokenTTL     = 86400
	mazeTrack        = 4096 // addresses and links counted at once
	chainMax         = 64
)

// mazeLimits: name -> lowest, fixed maximum, value used when the operator names none.
var mazeLimits = map[string][3]int64{
	"conc":         {1, 64, 8},            // slow downloads in progress at once
	"per_ip_min":   {1, 120, 30},          // pages per address per minute
	"global_min":   {1, 6000, 600},        // pages per process per minute
	"max_bytes":    {1024, 262144, 65536}, // bytes in one answer
	"drip_ms":      {0, 60000, 20000},     // how long a slow download may last
	"drip_bps":     {64, 2048, 512},       // its bytes per second
	"session_reqs": {1, 2000, 400},        // pages per decoy link
}

var (
	mazeModes      = []string{"off", "observe", "on"}
	mazeNameRx     = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,40}$`)
	mazeIDRx       = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,24}$`)
	mazeWordRx     = regexp.MustCompile(`^[a-z]{1,16}$`)
	mazeSaltRx     = regexp.MustCompile(`^[0-9a-z]{8,32}$`)
	mazeTitleRx    = regexp.MustCompile(`^[A-Za-z0-9 _.,:()/#+-]{1,80}$`)
	mazeNoticeRx   = regexp.MustCompile(`^[\x20-\x7e]{0,400}$`)
	mazeCentralRx  = regexp.MustCompile(`^(https://[a-z0-9](?:[a-z0-9.-]{0,98}[a-z0-9])?(?::[0-9]{1,5})?)/c/tr1_[0-9a-f]{10}_[0-9a-f]{8}_[0-9a-f]{8}_zc_[0-9a-f]{16}$`)
	chainSuffixRx  = regexp.MustCompile(`^\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$`)
	cbHostRx       = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$`)
	cbIPv4Rx       = regexp.MustCompile(`^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$`)
	mazeShapeCTs   = map[string][]string{"list": {"json", "yaml", "xml", "html"}, "kv": {"dotenv", "ini", "yaml", "json", "xml"}, "doc": {"html", "json", "yaml", "xml"}, "drip": {"bin"}}
	mazeCTs        = map[string]string{"json": "application/json; charset=utf-8", "dotenv": "text/plain; charset=utf-8", "yaml": "text/plain; charset=utf-8", "ini": "text/plain; charset=utf-8", "xml": "application/xml; charset=utf-8", "html": "text/html; charset=utf-8", "bin": "application/octet-stream"}
	mazeStacks     = []string{"any", "node", "python", "go", "php", "ruby", "java"}
	mazeKinds      = []string{"id", "word2", "ts", "int", "link", "canary_key", "canary_uri", "central", "hex"}
	mazeArg        = map[string][2]int64{"link": {1, 4}, "hex": {4, 64}, "int": {1, 1000000000}}
	mazeTplKeys    = map[string][]string{"list": {"fields", "n", "wrap", "next"}, "kv": {"keys", "title"}, "doc": {"fields", "title"}, "drip": {"label"}}
	mazeBaseKeys   = []string{"id", "layer", "ct", "shape", "st"}
	mazeSectionKey = []string{"mode", "salt", "limits", "notice", "tpl", "words", "central"}
	// Path words: two of them, chosen by the installation's own key, make the path under which these pages live.
	mazePathWords = strings.Split("ops svc core data sync mgmt node pool vault stage build batch queue store cache relay audit index meta state shard backup export report "+
		"config deploy cluster service internal private system console control gateway storage archive records account billing project release runtime monitor metrics "+
		"events tasks jobs logs bucket volume portal manage panel tools infra platform registry secrets settings staging support tenant", " ")
	// Which decoys get the link line, and how a comment starts in each ("=" is a NAME=value line).
	mazeDecoyLink = map[string]string{"env": "=", "aws_credentials": "# ", "ci": "# ", "kube": "# ", "npmrc": "# ", "php": "// ", "sql": "-- ", "ssh": "# ", "git_config": "# "}
	// {W0}…{W5}: the names the decoys of this installation agree on (see decoyWorld).
	mazeURIForms = []string{"postgres://{W1}:{T}@{W0}:5432/{W2}", "redis://default:{T}@cache.internal:6379/0", "https://{W5}:{T}@{W3}/{W4}.git", "amqp://svc:{T}@queue.internal:5672/main"}
	mazeHeaders  = [][2]string{{"Cache-Control", "private, no-store"}, {"X-Robots-Tag", "noindex, nofollow"}, {"Content-Security-Policy", "default-src 'none'"}, {"X-Content-Type-Options", "nosniff"}}
	mazeTextEsc  = strings.NewReplacer("&", "&#38;", "<", "&#60;", ">", "&#62;", `"`, "&#34;", "'", "&#39;")
	mazeJSONEsc  = strings.NewReplacer(`"`, `\"`, `\`, `\\`)
)

func strIn(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// mazeJSONLen is the length of a value as compact JSON with every character outside ASCII written as an escape: the
// size a section is measured by, the same number in every engine and on the rule server.
func mazeJSONLen(v any) int {
	switch x := v.(type) {
	case nil:
		return 4
	case bool:
		if x {
			return 4
		}
		return 5
	case float64:
		if x == math.Trunc(x) && math.Abs(x) < 1e15 {
			return len(strconv.FormatInt(int64(x), 10))
		}
		return len(strconv.FormatFloat(x, 'g', -1, 64))
	case string:
		n := 2
		for _, c := range x {
			switch {
			case c == '"' || c == '\\':
				n += 2
			case c < 32:
				if c == 8 || c == 9 || c == 10 || c == 12 || c == 13 {
					n += 2
				} else {
					n += 6
				}
			case c <= 127:
				n++
			case c <= 0xFFFF:
				n += 6
			default:
				n += 12
			}
		}
		return n
	case []any:
		n := 2
		if len(x) > 1 {
			n += len(x) - 1
		}
		for _, e := range x {
			n += mazeJSONLen(e)
		}
		return n
	case map[string]any:
		n := 2
		if len(x) > 1 {
			n += len(x) - 1
		}
		for k, e := range x {
			n += mazeJSONLen(k) + 1 + mazeJSONLen(e)
		}
		return n
	}
	return 0
}

type mazeField struct {
	name, kind string
	n          int
}

type mazeTpl struct {
	id, ct, shape, st, title, wrap, next, label string
	layer                                       int
	n                                           [2]int
	fields                                      []mazeField
}

// MazeSection is a `maze` policy section that passed the checks.
type MazeSection struct {
	Mode    string
	Salt    string
	Notice  string
	Limits  map[string]int64
	Words   []string
	Central []string
	tpl     []mazeTpl
}

// TemplateIDs lists the page descriptions of the section, in order.
func (m *MazeSection) TemplateIDs() []string {
	out := make([]string, 0, len(m.tpl))
	for i := range m.tpl {
		out = append(out, m.tpl[i].id)
	}
	return out
}

// mazePairsFault: a list of [name, kind] or [name, kind, n]. "" when well formed, "drop" when a kind is not known,
// else a reason.
func mazePairsFault(v any) (string, []mazeField) {
	list, ok := v.([]any)
	if !ok || len(list) == 0 || len(list) > mazeFieldsMax {
		return "bad_fields", nil
	}
	seen := map[string]bool{}
	out := make([]mazeField, 0, len(list))
	for _, e := range list {
		p, ok := e.([]any)
		if !ok || (len(p) != 2 && len(p) != 3) {
			return "bad_fields", nil
		}
		name, ok1 := p[0].(string)
		kind, ok2 := p[1].(string)
		if !ok1 || !ok2 {
			return "bad_fields", nil
		}
		if !mazeNameRx.MatchString(name) || seen[name] {
			return "bad_name", nil
		}
		seen[name] = true
		if !strIn(mazeKinds, kind) {
			return "drop", nil
		}
		f := mazeField{name: name, kind: kind}
		if len(p) == 3 {
			rng, has := mazeArg[kind]
			n, okN := policyInt(p[2], rng[0], rng[1])
			if !has || !okN {
				return "bad_fields", nil
			}
			f.n = int(n)
		}
		out = append(out, f)
	}
	return "", out
}

// mazeTplFault checks one page description: "" when usable, "drop" when it names a kind this release does not know
// (it is left out and the section stays), else the reason the whole section is refused.
func mazeTplFault(v any) (string, mazeTpl) {
	var tp mazeTpl
	t, ok := v.(map[string]any)
	if !ok {
		return "bad_tpl", tp
	}
	id, ok := t["id"].(string)
	if !ok || !mazeIDRx.MatchString(id) {
		return "bad_name", tp
	}
	layer, ok := policyInt(t["layer"], 1, 4)
	if !ok {
		return "bad_tpl", tp
	}
	shape, ok1 := t["shape"].(string)
	ct, ok2 := t["ct"].(string)
	st, ok3 := "any", true
	if raw, has := t["st"]; has {
		st, ok3 = raw.(string)
	}
	if !ok1 || !ok2 || !ok3 {
		return "bad_tpl", tp
	}
	cts, known := mazeShapeCTs[shape]
	if _, knownCT := mazeCTs[ct]; !known || !knownCT || !strIn(mazeStacks, st) {
		return "drop", tp
	}
	if !strIn(cts, ct) {
		return "bad_tpl", tp
	}
	for k := range t {
		if !strIn(mazeBaseKeys, k) && !strIn(mazeTplKeys[shape], k) {
			return "bad_key", tp
		}
	}
	tp = mazeTpl{id: id, layer: int(layer), ct: ct, shape: shape, st: st, wrap: "items", next: "next", n: [2]int{1, 1}}
	if shape == "drip" {
		label, ok := t["label"].(string)
		if !ok || !mazeNameRx.MatchString(label) {
			return "bad_name", tp
		}
		tp.label = label
		return "", tp
	}
	if raw, has := t["title"]; has {
		title, ok := raw.(string)
		if !ok || !mazeTitleRx.MatchString(title) {
			return "bad_name", tp
		}
		tp.title = title
	}
	for _, k := range []string{"wrap", "next"} {
		if raw, has := t[k]; has {
			name, ok := raw.(string)
			if !ok || !mazeNameRx.MatchString(name) {
				return "bad_name", tp
			}
			if k == "wrap" {
				tp.wrap = name
			} else {
				tp.next = name
			}
		}
	}
	rows := t["fields"]
	if shape == "kv" {
		rows = t["keys"]
	}
	f, fields := mazePairsFault(rows)
	if f != "" {
		return f, tp
	}
	tp.fields = fields
	if shape == "list" {
		n, ok := t["n"].([]any)
		if !ok || len(n) != 2 {
			return "bad_tpl", tp
		}
		n0, ok0 := policyInt(n[0], 1, 64)
		n1, ok1 := policyInt(n[1], 1, 64)
		if !ok0 || !ok1 || n0 > n1 {
			return "bad_tpl", tp
		}
		tp.n = [2]int{int(n0), int(n1)}
	}
	if _, has := t["title"]; shape == "doc" && !has {
		return "bad_tpl", tp
	}
	return "", tp
}

// validateMaze checks the `maze` section. One fault refuses the whole section; a page description with an unknown
// kind is left out alone. A limit above this engine's fixed maximum is cut to it.
func validateMaze(secAny any, _ int64) (any, string) {
	sec, ok := secAny.(map[string]any)
	if !ok {
		return nil, "bad_type"
	}
	for k := range sec {
		if !strIn(mazeSectionKey, k) {
			return nil, "bad_key"
		}
	}
	if mazeJSONLen(sec) > mazeSectionBytes {
		return nil, "too_large"
	}
	m := &MazeSection{Limits: map[string]int64{}}
	if mode, _ := sec["mode"].(string); mode == "observe" || mode == "on" {
		m.Mode = mode
	} else {
		return nil, "bad_mode"
	}
	if salt, ok := sec["salt"].(string); ok && mazeSaltRx.MatchString(salt) {
		m.Salt = salt
	} else {
		return nil, "bad_salt"
	}
	lim, ok := sec["limits"].(map[string]any)
	if !ok {
		return nil, "bad_limits"
	}
	for k, v := range lim {
		rng, known := mazeLimits[k]
		n, okN := policyInt(v, rng[0], policyMaxInt)
		if !known || !okN {
			return nil, "bad_limits"
		}
		if n > rng[1] {
			n = rng[1]
		}
		m.Limits[k] = n
	}
	if raw, has := sec["notice"]; has {
		notice, ok := raw.(string)
		if !ok || !mazeNoticeRx.MatchString(notice) {
			return nil, "bad_notice"
		}
		m.Notice = notice
	}
	tpl, ok := sec["tpl"].([]any)
	if !ok {
		return nil, "bad_tpl"
	}
	if len(tpl) > mazeTplMax {
		return nil, "too_many"
	}
	ids := map[string]bool{}
	for _, t := range tpl {
		f, tp := mazeTplFault(t)
		if f == "drop" {
			continue
		}
		if f != "" {
			return nil, f
		}
		if ids[tp.id] {
			return nil, "bad_tpl"
		}
		ids[tp.id] = true
		m.tpl = append(m.tpl, tp)
	}
	if len(m.tpl) == 0 {
		return nil, "no_templates"
	}
	words, ok := sec["words"].([]any)
	if !ok || len(words) < 8 || len(words) > mazeWordsMax {
		return nil, "bad_words"
	}
	for _, w := range words {
		ws, ok := w.(string)
		if !ok || !mazeWordRx.MatchString(ws) {
			return nil, "bad_words"
		}
		m.Words = append(m.Words, ws)
	}
	m.Central = []string{}
	if raw, has := sec["central"]; has {
		central, ok := raw.([]any)
		if !ok || len(central) > mazeCentralMax {
			return nil, "bad_central"
		}
		seen := map[string]bool{}
		for _, u := range central {
			us, ok := u.(string)
			if !ok || len(us) > 200 || !mazeCentralRx.MatchString(us) {
				return nil, "bad_central"
			}
			m.Central = append(m.Central, us)
		}
		for _, us := range m.Central {
			if seen[us] {
				return nil, "bad_central"
			}
			seen[us] = true
		}
	}
	return m, ""
}

// ChainSection is a `chain` policy section that passed the checks: literal host-name endings, each with a leading
// dot, at least two labels and a first label of three characters or more. Used only to recognise a call-back host
// in a request a rule has already acted on.
type ChainSection struct{ OAST []string }

func validateChain(secAny any, _ int64) (any, string) {
	sec, ok := secAny.(map[string]any)
	if !ok {
		return nil, "bad_type"
	}
	for k := range sec {
		if k != "oast" {
			return nil, "bad_key"
		}
	}
	out := &ChainSection{OAST: []string{}}
	raw, has := sec["oast"]
	if !has {
		return out, ""
	}
	o, ok := raw.([]any)
	if !ok {
		return nil, "bad_type"
	}
	if len(o) > chainMax {
		return nil, "too_many"
	}
	seen := map[string]bool{}
	for _, e := range o {
		s, ok := e.(string)
		if !ok || len(s) > 100 || !chainSuffixRx.MatchString(s) || len(strings.SplitN(s[1:], ".", 2)[0]) < 3 {
			return nil, "bad_entry"
		}
		out.OAST = append(out.OAST, s)
	}
	for _, s := range out.OAST {
		if seen[s] {
			return nil, "bad_entry"
		}
		seen[s] = true
	}
	return out, ""
}

func cbHostChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.'
}

// cbHostOK: a host name as it may be reported: lower-case labels and a top-level name of letters, or a public IPv4 address.
func cbHostOK(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	if cbIPv4Rx.MatchString(h) {
		a, err := netip.ParseAddr(h)
		return err == nil && a.String() == h && !isProtected(a)
	}
	return cbHostRx.MatchString(h)
}

func cbHostAt(t string, i int) string {
	j := i
	for j < len(t) && j-i <= 253 && cbHostChar(t[j]) {
		j++
	}
	h := strings.TrimRight(t[i:j], ".")
	if cbHostOK(h) {
		return h
	}
	return ""
}

// CallbackHost returns the call-back host named in an attack request and its kind ("jndi", "oast" or "cmdi"), or
// "", "". It is looked for only in the path and query of a request a rule has already acted on, and only in three
// fixed forms: a `${jndi:<scheme>://host` lookup, a host under one of the endings in suffixes (from the `chain`
// policy section), and curl / wget followed by a host right after a shell separator. An ordinary parameter that
// carries an address (?url=, ?redirect_uri=) is never read.
func CallbackHost(path, query string, suffixes []string) (host, kind string) {
	raw := cut(path, maxPath) + "?" + cut(query, maxQuery)
	b := make([]byte, 0, len(raw))
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == '%' && i+2 < len(raw) {
			if v, err := strconv.ParseUint(raw[i+1:i+3], 16, 8); err == nil && isHexDigit(raw[i+1]) && isHexDigit(raw[i+2]) {
				if v >= 32 && v < 127 {
					c = byte(v)
					i += 2
				} else if v == 10 || v == 13 {
					c = '\n'
					i += 2
				}
			}
		}
		if c >= 'A' && c <= 'Z' {
			c += 32
		}
		b = append(b, c)
	}
	t := string(b)
	n := len(t)
	i := strings.Index(t, "${jndi:")
	for tries := 0; i >= 0 && tries < 4; tries++ {
		j := i + 7
		s0 := j
		for j < n && j-s0 < 8 && t[j] >= 'a' && t[j] <= 'z' {
			j++
		}
		if j-s0 >= 2 && strings.HasPrefix(t[j:], "://") {
			if h := cbHostAt(t, j+3); h != "" {
				return h, "jndi"
			}
		}
		next := strings.Index(t[i+7:], "${jndi:")
		if next < 0 {
			break
		}
		i += 7 + next
	}
	for si, sfx := range suffixes {
		if si >= chainMax {
			break
		}
		if sfx == "" {
			continue // an empty suffix names no host
		}
		at := strings.Index(t, sfx)
		for tries := 0; at >= 0 && tries < 4; tries++ {
			end := at + len(sfx)
			if end >= n || !cbHostChar(t[end]) {
				st := at
				for st > 0 && at-st < 200 && cbHostChar(t[st-1]) {
					st--
				}
				h := strings.TrimLeft(t[st:end], ".-")
				if len(h) > len(sfx)-1 && cbHostOK(h) {
					return h, "oast"
				}
			}
			next := strings.Index(t[at+1:], sfx)
			if next < 0 {
				break
			}
			at += 1 + next
		}
	}
	for _, tool := range []string{"curl", "wget"} {
		at := strings.Index(t, tool)
		for tries := 0; at >= 0 && tries < 4; tries++ {
			st := at
			for st > 0 && (t[st-1] == ' ' || t[st-1] == '+') {
				st--
			}
			sep := false
			if st > 0 {
				lead := t[st-1]
				sep = lead == ';' || lead == '|' || lead == '`' || lead == '\n' || (lead == '(' && st > 1 && t[st-2] == '$') || (lead == '&' && st > 1 && t[st-2] == '&')
			}
			j := at + 4
			j0 := j
			for {
				if j < n && (t[j] == ' ' || t[j] == '+') {
					j++
				} else if strings.HasPrefix(t[minInt(j, n):], "${ifs}") {
					j += 6
				} else if strings.HasPrefix(t[minInt(j, n):], "$ifs") {
					j += 4
				} else {
					break
				}
			}
			if sep && j > j0 && j <= n {
				if strings.HasPrefix(t[j:], "http://") {
					j += 7
				} else if strings.HasPrefix(t[j:], "https://") {
					j += 8
				}
				if h := cbHostAt(t, j); h != "" {
					return h, "cmdi"
				}
			}
			next := -1
			if at+4 <= n {
				next = strings.Index(t[at+4:], tool)
			}
			if next < 0 {
				break
			}
			at += 4 + next
		}
	}
	return "", ""
}

func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// mazeRng: numbers for a page. A small generator seeded from the installation key, the policy salt and the link, so
// that a page is the same on every worker and in every engine, and different for every installation and every link.
type mazeRng struct{ a uint32 }

func newMazeRng(seed []byte) *mazeRng { return &mazeRng{a: binary.BigEndian.Uint32(seed[:4])} }

func (r *mazeRng) next() uint32 {
	r.a += 0x6D2B79F5
	t := r.a
	t = (t ^ (t >> 15)) * (t | 1)
	t ^= t + (t^(t>>7))*(t|61)
	return t ^ (t >> 14)
}

// take returns the next n bytes of a slow download: four from every number, a last incomplete group cut short.
func (r *mazeRng) take(n int) []byte {
	out := make([]byte, 0, n+4)
	for len(out) < n {
		out = binary.BigEndian.AppendUint32(out, r.next())
	}
	return out[:n]
}

type mazeLim struct{ conc, perIPMin, globalMin, maxBytes, dripMS, dripBPS, sessionReqs int64 }

// mazeState is the section in force.
type mazeState struct {
	mode, salt, notice, prefix, w1, w2 string
	words, central                     []string
	lim                                mazeLim
	limits                             map[string]int64
	pick                               [2][5][]*mazeTpl
	slow                               bool
	templates                          int
	startsS                            int64
}

type mazeToken struct {
	t          int64
	orig, sid  string
	layer, cur int
	head       string
}

type mazeDrip struct {
	total, bps int
	ms         int
	seed       []byte
	held       bool // counted as in progress; released when the response is over
}

type mazePage struct {
	id, ct, label string
	layer         int
	body          []byte
	drip          *mazeDrip
}

type mazeSess struct {
	n, b int64
	t0   time.Duration
}

type mazeWin struct {
	t time.Duration
	n int64
}

type mazeCounters struct {
	active, served, bytes, refused, observed, rotated atomic.Int64
	winServed, winBytes, winRefused                   atomic.Int64
	mu                                                sync.Mutex // guards everything below
	sess                                              map[string]*mazeSess
	perIP                                             map[string]*mazeWin
	minute, second                                    mazeWin
	told                                              map[string]time.Duration
	tokens                                            float64
	refill                                            time.Duration
}

type chainState struct{ oast []string }

// mazeRender writes one page. Returns nil when there is no page for the link.
func (s *Shield) mazeRender(m *mazeState, tok *mazeToken, stream bool, ipStr string) *mazePage {
	si := 0
	if stream {
		si = 1
	}
	pick := &m.pick[si]
	cands := pick[tok.layer]
	if len(cands) == 0 {
		return nil
	}
	tp := cands[tok.cur%len(cands)]
	mac := hmac.New(sha256.New, s.ck)
	mac.Write([]byte("mr|" + m.salt + "|" + tok.head))
	seed := mac.Sum(nil)
	if tp.shape == "drip" {
		total := m.lim.dripMS * m.lim.dripBPS / 1000
		if total > m.lim.maxBytes {
			total = m.lim.maxBytes
		}
		return &mazePage{id: tp.id, layer: tp.layer, ct: mazeCTs["bin"], label: tp.label, drip: &mazeDrip{total: int(total), bps: int(m.lim.dripBPS), ms: int(m.lim.dripMS), seed: seed}}
	}
	rng := newMazeRng(seed)
	words := m.words
	nw := uint32(len(words))
	link := func(layer, cur int) string {
		cc := pick[layer]
		out := m.prefix + s.mazeToken(tok.t, tok.orig, tok.sid, layer, cur)
		if len(cc) > 0 {
			if to := cc[cur%len(cc)]; to.shape == "drip" {
				out += "/" + strings.ToLower(to.label)
			}
		}
		return out
	}
	canary := func() string { return s.canaryFor(ipStr, "2", fmt.Sprintf("%03x", rng.next()&0xfff)) }
	uri := func() string {
		form := strings.Replace(mazeURIForms[rng.next()%uint32(len(mazeURIForms))], "{T}", canary(), 1)
		if strings.Contains(form, "{W") {
			for i, word := range s.decoyWorld().words {
				form = strings.ReplaceAll(form, "{W"+strconv.Itoa(i)+"}", word)
			}
		}
		return form
	}
	// text, is a number
	value := func(kind string, n int) (string, bool) {
		switch kind {
		case "id":
			return strconv.FormatUint(uint64(100000+rng.next()%900000), 10), true
		case "int":
			if n == 0 {
				n = 10000
			}
			return strconv.FormatUint(uint64(rng.next()%uint32(n+1)), 10), true
		case "word2":
			a := words[rng.next()%nw]
			return a + "-" + words[rng.next()%nw], false
		case "ts":
			return time.Unix(tok.t-int64(rng.next()%7776000), 0).UTC().Format("2006-01-02T15:04:05Z"), false
		case "hex":
			if n == 0 {
				n = 16
			}
			var sb strings.Builder
			for sb.Len() < n {
				fmt.Fprintf(&sb, "%08x", rng.next())
			}
			return sb.String()[:n], false
		case "link":
			layer := n
			if layer == 0 {
				layer = tp.layer + 1
				if layer > 4 {
					layer = 4
				}
			}
			return link(layer, int(rng.next()&0xffffff)), false
		case "canary_key":
			return canary(), false
		case "central":
			if len(m.central) > 0 {
				return m.central[rng.next()%uint32(len(m.central))] + "/" + tok.orig, false
			}
			return uri(), false // without a usable central address the field is filled like `canary_uri`
		case "canary_uri":
			return uri(), false
		}
		return "", false
	}
	type cellT struct {
		name, text string
		num, link  bool
	}
	row := func() []cellT {
		out := make([]cellT, len(tp.fields))
		for i, f := range tp.fields {
			v, num := value(f.kind, f.n)
			out[i] = cellT{f.name, v, num, f.kind == "link"}
		}
		return out
	}
	jsonPair := func(b *strings.Builder, p cellT) {
		b.WriteString(`"` + p.name + `":`)
		if p.num {
			b.WriteString(p.text)
		} else {
			b.WriteString(`"` + p.text + `"`)
		}
	}
	yamlPair := func(b *strings.Builder, p cellT) {
		b.WriteString(p.name + ": ")
		if p.num {
			b.WriteString(p.text)
		} else {
			b.WriteString(`"` + p.text + `"`)
		}
	}
	cell := func(p cellT) string {
		if p.link {
			return `<a href="` + p.text + `" rel="nofollow">` + p.text + `</a>`
		}
		return p.text
	}
	htmlHead := func(title string) string {
		return "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"robots\" content=\"noindex,nofollow\"><title>" + title + "</title></head><body>\n<h1>" + title + "</h1>\n"
	}
	ct := tp.ct
	notice := m.notice
	if tp.shape == "list" {
		notice = ""
	}
	limit := int(m.lim.maxBytes)
	var body strings.Builder
	if tp.shape == "list" {
		count := tp.n[0] + int(rng.next()%uint32(tp.n[1]-tp.n[0]+1))
		items := make([]string, 0, count)
		size := 0
		for k := 0; k < count; k++ {
			r := row()
			var one strings.Builder
			switch ct {
			case "json":
				one.WriteString("{")
				for x, p := range r {
					if x > 0 {
						one.WriteString(",")
					}
					jsonPair(&one, p)
				}
				one.WriteString("}")
			case "yaml":
				for x, p := range r {
					if x > 0 {
						one.WriteString("    ")
					} else {
						one.WriteString("  - ")
					}
					yamlPair(&one, p)
					one.WriteString("\n")
				}
			case "xml":
				one.WriteString("  <item>\n")
				for _, p := range r {
					one.WriteString(`    <entry name="` + p.name + `">` + p.text + "</entry>\n")
				}
				one.WriteString("  </item>\n")
			default:
				one.WriteString("<tr>")
				for _, p := range r {
					one.WriteString("<td>" + cell(p) + "</td>")
				}
				one.WriteString("</tr>\n")
			}
			if k > 0 && size+one.Len() > limit-512 {
				break
			}
			size += one.Len() + 1
			items = append(items, one.String())
		}
		more := link(tp.layer, (tok.cur+len(cands))&0xffffff)
		switch ct {
		case "json":
			body.WriteString(`{"` + tp.wrap + `":[` + strings.Join(items, ",") + `],"` + tp.next + `":"` + more + "\"}\n")
		case "yaml":
			body.WriteString(tp.wrap + ":\n" + strings.Join(items, "") + tp.next + `: "` + more + "\"\n")
		case "xml":
			body.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<list name=\"" + tp.wrap + "\">\n" + strings.Join(items, "") + `  <next name="` + tp.next + `">` + more + "</next>\n</list>\n")
		default:
			body.WriteString(htmlHead(tp.wrap) + "<table>\n<tr>")
			for _, f := range tp.fields {
				body.WriteString("<th>" + f.name + "</th>")
			}
			body.WriteString("</tr>\n" + strings.Join(items, "") + "</table>\n<p><a href=\"" + more + "\" rel=\"nofollow\">" + tp.next + "</a></p>\n</body></html>\n")
		}
	} else {
		r := row()
		switch ct {
		case "json":
			hasTitle, hasNotice := false, false
			for _, f := range tp.fields {
				hasTitle = hasTitle || f.name == "title"
				hasNotice = hasNotice || f.name == "notice"
			}
			body.WriteString("{")
			first := true
			sep := func() {
				if !first {
					body.WriteString(",")
				}
				first = false
			}
			if tp.title != "" && !hasTitle {
				sep()
				body.WriteString(`"title":"` + tp.title + `"`)
			}
			if notice != "" && !hasNotice {
				sep()
				body.WriteString(`"notice":"` + mazeJSONEsc.Replace(notice) + `"`)
			}
			for _, p := range r {
				sep()
				jsonPair(&body, p)
			}
			body.WriteString("}\n")
		case "yaml", "dotenv":
			if tp.title != "" {
				body.WriteString("# " + tp.title + "\n")
			}
			if notice != "" {
				body.WriteString("# " + notice + "\n")
			}
			for _, p := range r {
				if ct == "yaml" {
					yamlPair(&body, p)
				} else {
					body.WriteString(p.name + "=" + p.text)
				}
				body.WriteString("\n")
			}
		case "ini":
			if notice != "" {
				body.WriteString("; " + notice + "\n")
			}
			title := tp.title
			if title == "" {
				title = "default"
			}
			body.WriteString("[" + title + "]\n")
			for _, p := range r {
				body.WriteString(p.name + " = " + p.text + "\n")
			}
		case "xml":
			body.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<document")
			if tp.title != "" {
				body.WriteString(` title="` + tp.title + `"`)
			}
			body.WriteString(">\n")
			if notice != "" {
				body.WriteString("  <notice>" + mazeTextEsc.Replace(notice) + "</notice>\n")
			}
			for _, p := range r {
				body.WriteString(`  <entry name="` + p.name + `">` + p.text + "</entry>\n")
			}
			body.WriteString("</document>\n")
		default:
			body.WriteString(htmlHead(tp.title))
			if notice != "" {
				body.WriteString("<p>" + mazeTextEsc.Replace(notice) + "</p>\n")
			}
			body.WriteString("<ul>\n")
			for _, p := range r {
				body.WriteString("<li>" + p.name + ": " + cell(p) + "</li>\n")
			}
			body.WriteString("</ul>\n</body></html>\n")
		}
	}
	out := body.String()
	if len(out) > limit {
		out = out[:limit]
	}
	return &mazePage{id: tp.id, layer: tp.layer, ct: mazeCTs[ct], body: []byte(out)}
}

// mazeApply puts a validated `maze` section in force at the lower of the local setting and the mode it names, with
// every limit the lowest of the local value, the policy's and the fixed maximum.
func (s *Shield) mazeApply(v *MazeSection) {
	li, pi := 0, 0
	for i, m := range mazeModes {
		if m == s.mazeLocal {
			li = i
		}
		if m == v.Mode {
			pi = i
		}
	}
	if pi < li {
		li = pi
	}
	if li == 0 {
		s.maze.Store(nil)
		return
	}
	m := &mazeState{mode: mazeModes[li], salt: v.Salt, notice: v.Notice, words: v.Words, templates: len(v.tpl), limits: map[string]int64{}}
	for k, rng := range mazeLimits {
		n := s.mazeLimitsLocal[k]
		if p, ok := v.Limits[k]; ok && p < n {
			n = p
		}
		if n > rng[1] {
			n = rng[1]
		}
		m.limits[k] = n
	}
	m.lim = mazeLim{m.limits["conc"], m.limits["per_ip_min"], m.limits["global_min"], m.limits["max_bytes"], m.limits["drip_ms"], m.limits["drip_bps"], m.limits["session_reqs"]}
	// A central address is used only when it is on the rule server this engine is connected to.
	origin := ""
	if u, err := neturl.Parse(s.Base); err == nil && u.Scheme == "https" && u.Hostname() != "" {
		host := strings.ToLower(u.Hostname())
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		origin = "https://" + host
		if p := u.Port(); p != "" && p != "443" {
			origin += ":" + p
		}
	}
	m.central = []string{}
	if origin != "" {
		for _, u := range v.Central {
			if sub := mazeCentralRx.FindStringSubmatch(u); sub != nil && sub[1] == origin {
				m.central = append(m.central, u)
			}
		}
	}
	// Which page descriptions answer a link of each layer: the layer itself, else the nearest lower one, else the
	// nearest higher one. [0] where a response cannot be written piece by piece (no slow download), [1] where it can.
	m.slow = m.lim.dripMS >= 1000 && m.lim.dripMS*m.lim.dripBPS/1000 >= 1
	for si, stream := range []bool{false, m.slow} {
		for layer := 1; layer <= 4; layer++ {
			order := []int{layer}
			for l := layer - 1; l >= 1; l-- {
				order = append(order, l)
			}
			for l := layer + 1; l <= 4; l++ {
				order = append(order, l)
			}
			for _, l := range order {
				var c []*mazeTpl
				for i := range v.tpl {
					t := &v.tpl[i]
					if t.layer == l && (t.st == "any" || t.st == s.mzStack) && (stream || t.shape != "drip") {
						c = append(c, t)
					}
				}
				if len(c) > 0 {
					m.pick[si][layer] = c
					break
				}
			}
		}
	}
	mac := hmac.New(sha256.New, s.ck)
	mac.Write([]byte("maze-prefix"))
	b := mac.Sum(nil)
	m.w1 = mazePathWords[int(b[0])%len(mazePathWords)]
	m.w2 = mazePathWords[int(b[1])%len(mazePathWords)]
	m.prefix = "/" + m.w1 + "/" + m.w2 + "/"
	m.startsS = (m.lim.globalMin + 5) / 6
	if m.startsS > mazeStartsPerS {
		m.startsS = mazeStartsPerS
	}
	s.maze.Store(m)
}

// orig is the mark of an address: the first 8 characters of a keyed hash. It says "the same address as before" to
// this installation and nothing to anyone else.
func (s *Shield) orig(ip string) string { return s.h("o|" + ip)[:8] }

// canaryFor mints the second canary form, "<prefix>_<mark of the address it is given to><kind><3 characters><mac>":
// any worker that shares the seed can tell who received it without a table. Kinds: 0 decoy, 1 replaced value,
// 2 follow-up page.
func (s *Shield) canaryFor(ip, kind, x3 string) string {
	nonce := s.orig(ip) + kind + x3
	// (The canaries of follow-up pages are many, and each names its receiver itself: they are not put into the table.)
	if kind != "2" {
		s.mu.Lock()
		if len(s.issued) >= 4096 {
			for k := range s.issued {
				delete(s.issued, k)
				break
			}
		}
		s.issued[nonce] = ip
		s.mu.Unlock()
	}
	return s.pfx + "_" + nonce + s.h("m2|" + nonce)[:20]
}

// mazeToken makes a link: "<issued (8 hex, Unix seconds)><mark of the address (8)><session (8)><layer (1)><cursor (6 hex)><mac (16)>".
func (s *Shield) mazeToken(t int64, orig, sid string, layer, cur int) string {
	head := fmt.Sprintf("%08x%s%s%d%06x", t, orig, sid, layer, cur)
	return head + s.h("mt|" + head)[:16]
}

func (s *Shield) mazeParse(pl string, at int) *mazeToken {
	if len(pl) < at+mazeTokenLen {
		return nil
	}
	seg := pl[at : at+mazeTokenLen]
	for i := 0; i < mazeTokenLen; i++ {
		c := seg[i]
		if i == 24 {
			if c < '1' || c > '4' {
				return nil
			}
		} else if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return nil
		}
	}
	if tail := pl[at+mazeTokenLen:]; tail != "" {
		if tail[0] != '/' || len(tail) < 2 || len(tail) > 41 {
			return nil
		}
		for i := 1; i < len(tail); i++ {
			c := tail[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-') {
				return nil
			}
		}
	}
	head := seg[:31]
	if !hmac.Equal([]byte(seg[31:]), []byte(s.h("mt|" + head)[:16])) {
		return nil
	}
	t, _ := strconv.ParseInt(head[:8], 16, 64)
	cur, _ := strconv.ParseInt(head[25:31], 16, 64)
	return &mazeToken{t: t, orig: head[8:16], sid: head[16:24], layer: int(head[24] - '0'), cur: int(cur), head: head}
}

// mazeLink is the line a decoy gets: a link signed for the address the decoy is given to, with the time it was given.
func (s *Shield) mazeLink(m *mazeState, k, ip, path string) string {
	t := s.mzWall()
	sid := s.h(fmt.Sprintf("ms|%s|%s|%d", ip, path, t))[:8]
	cur, _ := strconv.ParseInt(s.h("mc|" + sid)[:6], 16, 64)
	href := m.prefix + s.mazeToken(t, s.orig(ip), sid, 1, int(cur))
	if lead := mazeDecoyLink[k]; lead != "=" {
		return lead + m.w1 + " " + m.w2 + ": " + href + "\n"
	}
	return strings.ToUpper(m.w1) + "_" + strings.ToUpper(m.w2) + "_URL=" + href + "\n"
}

// heldLocally reports whether the address is in the local quarantine (its own, or that of a /56 or /48 that holds it), alone.
func (s *Shield) heldLocally(a netip.Addr) bool {
	if !a.IsValid() {
		return false
	}
	now := time.Now()
	k := qKey(a)
	s.mu.RLock()
	exp, ok := s.quarantine[k]
	wide := false
	if len(s.qWide) > 0 {
		if p56, p48, named := qWideNames(k); named {
			e56, ok56 := s.qWide[p56]
			e48, ok48 := s.qWide[p48]
			wide = (ok56 && now.Before(e56)) || (ok48 && now.Before(e48))
		}
	}
	s.mu.RUnlock()
	return (ok && now.Before(exp)) || wide
}

// mazeTell: told to OnEvent and reported, at most once per address in ten seconds: which link, how far, how much so
// far. Nothing of a page is part of it. These reports have a budget of their own (10, one more a second), so that
// they cannot use up the budget of decoy and canary reports.
func (s *Shield) mazeTell(kind, ip string, tok *mazeToken, layer int, n, b int64, secs float64, now time.Duration, observe bool) {
	N := &s.mz
	key := kind + "|" + ip
	N.mu.Lock()
	if last, ok := N.told[key]; ok && now-last < 10*time.Second {
		N.mu.Unlock()
		return
	}
	if len(N.told) >= 1024 {
		N.told = map[string]time.Duration{}
	}
	N.told[key] = now
	N.tokens += (now - N.refill).Seconds()
	if N.tokens > 10 {
		N.tokens = 10
	}
	N.refill = now
	send := N.tokens >= 1
	if send {
		N.tokens--
	}
	N.mu.Unlock()
	shown := ip
	if s.maskIPs && ip != "" {
		if !strings.Contains(ip, ":") {
			shown = ip[:strings.LastIndexByte(ip, '.')+1] + "x"
		} else {
			parts := strings.Split(ip, ":")
			if len(parts) > 3 {
				parts = parts[:3]
			}
			shown = strings.Join(parts, ":") + "::x"
		}
	}
	reason := ""
	if observe {
		reason = "observe"
	}
	s.notify(Event{Type: kind, IP: shown, Rule: tok.sid, N: int(n), Status: layer, Reason: reason})
	if !s.cloudEnabled || s.events == nil {
		return
	}
	if !send || !s.cloudReady() {
		s.cDropped.Add(1)
		return
	}
	if secs < 0 {
		secs = 0
	}
	detail := map[string]any{"orig": tok.orig, "sid": tok.sid, "layer": layer, "n": n, "b": b, "s": int64(math.Round(secs)), "narrow": false}
	if observe {
		detail["mode"] = "observe"
	}
	select {
	case s.events <- eventItem{kind: kind, ip: ip, detail: detail}:
	default:
		s.cDropped.Add(1)
	}
}

// mazeGate decides a request under the path of the follow-up pages. It returns a page, the ordinary refusal when a
// limit is reached, or a zero decision: the request goes on as if this did not exist (which, for a quarantined
// address, is the ordinary refusal one step later).
func (s *Shield) mazeGate(m *mazeState, r *http.Request, pl string, ip, scope netip.Addr, ipStr string, narrow, test, stream bool) decision {
	tok := s.mazeParse(pl, len(m.prefix))
	if tok == nil || test {
		return decision{}
	}
	wall := s.mzWall()
	if tok.t > wall+300 || wall-tok.t > mazeTokenTTL {
		return decision{}
	}
	// The same order as every rule: private addresses, the allow-list, known crawlers and IsProtected callers first.
	if !ip.IsValid() || isProtected(ip) || !s.mayAct("maze", ip, scope, pl, r, false) {
		return decision{}
	}
	if narrow {
		return decision{}
	}
	N := &s.mz
	now := s.mzClock()
	own := tok.orig == s.orig(ipStr)
	// Quarantined here, or (the link being this address's own and younger than a quarantine lasts) by the worker that signed it.
	lasts := int64(s.quarantineTTL / time.Second)
	if s.escalate {
		lasts = 120
	}
	held := s.heldLocally(ip) || (own && wall-tok.t < lasts)
	if !held {
		// Not a quarantined address. When the link was signed for another address, that is worth a report; nothing else happens.
		if !own {
			N.rotated.Add(1)
			N.mu.Lock()
			var n, b int64
			var secs float64
			if se := N.sess[tok.sid]; se != nil {
				n, b, secs = se.n, se.b, (now - se.t0).Seconds()
			}
			N.mu.Unlock()
			s.mazeTell("maze_rotate", ipStr, tok, tok.layer, n, b, secs, now, false)
		}
		return decision{}
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return decision{}
	}
	observe := m.mode != "on" || s.Mode != "enforce" || s.MirageMode != "deceive"
	lim := &m.lim
	N.mu.Lock()
	se := N.sess[tok.sid]
	if se == nil {
		if len(N.sess) >= mazeTrack {
			for k := range N.sess {
				delete(N.sess, k)
				break
			}
		}
		se = &mazeSess{t0: now}
		N.sess[tok.sid] = se
	}
	ok := false
	var per *mazeWin
	var secT, minT time.Duration
	if observe {
		se.n++
	} else {
		// Limits, cheapest first. Over any of them: the ordinary refusal.
		if now-N.second.t >= time.Second {
			N.second = mazeWin{t: now}
		}
		if now-N.minute.t >= time.Minute {
			N.minute = mazeWin{t: now}
		}
		per = N.perIP[ipStr]
		if per == nil || now-per.t >= time.Minute {
			if per == nil && len(N.perIP) >= mazeTrack {
				for k := range N.perIP {
					delete(N.perIP, k)
					break
				}
			}
			per = &mazeWin{t: now}
			N.perIP[ipStr] = per
		}
		ok = N.second.n < m.startsS && N.minute.n < lim.globalMin && per.n < lim.perIPMin && se.n < lim.sessionReqs
		if ok {
			// counted before the page is written, so that requests arriving together cannot all pass
			N.second.n++
			N.minute.n++
			per.n++
			se.n++
			secT, minT = N.second.t, N.minute.t
		}
	}
	sn, sb, secs := se.n, se.b, (now - se.t0).Seconds()
	N.mu.Unlock()
	if !own {
		N.rotated.Add(1)
		s.mazeTell("maze_rotate", ipStr, tok, tok.layer, sn, sb, secs, now, false)
	}
	if observe {
		N.observed.Add(1)
		s.mazeTell("maze_step", ipStr, tok, tok.layer, sn, sb, secs, now, true)
		return decision{}
	}
	var page *mazePage
	if ok {
		page = s.mazeRender(m, tok, stream && m.slow, ipStr)
		if page != nil && page.drip != nil && r.Method == http.MethodGet {
			if N.active.Add(1) > lim.conc {
				N.active.Add(-1)
				page = nil
			} else {
				page.drip.held = true
			}
		}
		if page == nil {
			// The page was not written: what was counted for it is taken back, from the windows it was counted in
			// only (a window that has started anew since holds the requests of others).
			N.mu.Lock()
			if N.second.t == secT && N.second.n > 0 {
				N.second.n--
			}
			if N.minute.t == minT && N.minute.n > 0 {
				N.minute.n--
			}
			if per.n > 0 {
				per.n--
			}
			if se.n > 0 {
				se.n--
			}
			N.mu.Unlock()
		}
	}
	if page == nil {
		N.refused.Add(1)
		N.winRefused.Add(1)
		return s.forbidden
	}
	size := int64(len(page.body))
	if page.drip != nil {
		size = int64(page.drip.total)
	} else {
		N.bytes.Add(size)
		N.winBytes.Add(size)
	}
	N.mu.Lock()
	se.b += size
	sb = se.b
	N.mu.Unlock()
	N.served.Add(1)
	N.winServed.Add(1)
	s.mazeTell("maze_step", ipStr, tok, page.layer, sn, sb, secs, now, false)
	if page.drip != nil {
		hdr := append(append([][2]string{}, mazeHeaders...), [2]string{"Content-Disposition", `attachment; filename="` + page.label + `"`})
		return decision{code: http.StatusOK, ct: page.ct, hdr: hdr, drip: page.drip}
	}
	return decision{code: http.StatusOK, ct: page.ct, body: page.body, hdr: mazeHeaders}
}

// mazeDripWrite writes a slow download: one piece a second. The handler's goroutine waits on a timer and on the
// request's context, so it ends the moment the client is gone or the server shuts down; a client that does not read
// is cut off by a write deadline shortly after the time limit. The count of downloads in progress is released when
// this returns, however it returns.
func (s *Shield) mazeDripWrite(w http.ResponseWriter, r *http.Request, dec decision) {
	d := dec.drip
	N := &s.mz
	if d.held {
		defer N.active.Add(-1)
	}
	h := w.Header()
	for _, kv := range dec.hdr {
		h.Set(kv[0], kv[1])
	}
	h.Set("Content-Type", dec.ct)
	w.WriteHeader(dec.code)
	if r.Method == http.MethodHead || d.total <= 0 {
		return
	}
	rc := http.NewResponseController(w)
	deadline := time.Duration(d.ms)*time.Millisecond + 2*time.Second
	_ = rc.SetWriteDeadline(time.Now().Add(deadline)) // not every server supports it; the loop below ends by its own count too
	started := s.mzClock()
	rng := newMazeRng(d.seed)
	for sent := 0; sent < d.total; {
		n := d.bps
		if d.total-sent < n {
			n = d.total - sent
		}
		if _, err := w.Write(rng.take(n)); err != nil {
			return
		}
		if err := rc.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
			return
		}
		sent += n
		N.bytes.Add(int64(n))
		N.winBytes.Add(int64(n))
		if sent >= d.total {
			return
		}
		if !s.mzSleep(r.Context(), time.Second) || s.mzClock()-started > deadline {
			return
		}
	}
}

// sleepCtx waits for d, or less when the context ends first (false).
func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// callback is the call-back host in an attack request (see CallbackHost), counted. nil when there is none.
func (s *Shield) callback(pl, q string) map[string]string {
	c := s.chain.Load()
	if c == nil {
		return nil
	}
	h, k := CallbackHost(pl, q, c.oast)
	if h == "" {
		return nil
	}
	s.cCallbacks.Add(1)
	return map[string]string{"h": h, "k": k}
}

// mazeTry is for tests: it puts a `maze` section in force the way a signed policy would, without a rule server.
// mode is the local setting, stack the runtime mark page descriptions are chosen by. It returns the reason the
// section is refused, or "".
func (s *Shield) mazeTry(section map[string]any, mode, stack string, chain map[string]any) string {
	v, why := validateMaze(section, 0)
	if why != "" {
		return why
	}
	s.mazeLocal = "off"
	if strIn(mazeModes, mode) {
		s.mazeLocal = mode
	}
	s.mzStack = stack
	s.mazeApply(v.(*MazeSection))
	if chain != nil {
		c, why := validateChain(chain, 0)
		if why != "" {
			return why
		}
		s.chain.Store(&chainState{oast: c.(*ChainSection).OAST})
	}
	return ""
}

// ---- Response check (the `dlp` policy section) ----------------------------------------------------------------------
//
// Looks at the text responses of the application for values that should not leave the server (an API key, a private
// key, a database password) and either counts them ("detect") or replaces them with a made-up value of exactly the
// same length ("swap"). It is off unless the operator switches it on locally (Options.DLP / REDME_SHIELD_DLP), and a
// policy can only lower what the operator chose. What to look for is described by the policy as plain data: a
// literal prefix, a character set from a fixed list, lengths. There are no patterns in a policy; the matchers below
// are fixed, and each reads a response once, left to right, with a hard length limit. A response is never
// collected: a piece is passed on as soon as it is seen, and only an unfinished candidate at the very end of a
// piece (at most a few hundred bytes) waits for the next one, for at most dlpHold. Any error, an exhausted time
// budget or binary content passes the response through unchanged.
const (
	dlpCap         = "dlp1"
	dlpMaxRules    = 64
	dlpPEMMax      = 8192 // a private key block longer than this is not looked at
	dlpURISpan     = 256  // bytes read after "scheme://" when looking for a password
	dlpHold        = 100 * time.Millisecond
	dlpVaultMax    = 64
	dlpVaultMinLen = 20
	dlpTokenMax    = 512
	dlpB62         = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
)

var (
	dlpModes     = []string{"off", "detect", "swap"}
	dlpCTDefault = []string{"text/", "application/json", "application/xml", "application/x-ndjson"}
	dlpShapeRx   = regexp.MustCompile(`^(?:/(?:~[0-9]{1,3})?){1,12}$`) // what a reported path looks like: /~7/~5
	dlpCTRx      = regexp.MustCompile(`^(?:text|application)/[a-z0-9.+*-]{0,60}$`)
	dlpIDRx      = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,24}$`)
	dlpSchemeRx  = regexp.MustCompile(`^[a-z][a-z0-9+.-]{1,15}$`)
	dlpSaltRx    = regexp.MustCompile(`^[A-Za-z0-9_.-]{0,64}$`)
	dlpUTF16Rx   = regexp.MustCompile(`charset=["']?(?:utf-?16|utf-?32|ucs)`)
	dlpSecretRx  = regexp.MustCompile(`(?i)KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL`)
	dlpAlphabets = map[string]string{
		"b64url": dlpB62 + "-_", "alnum_dash_us": dlpB62 + "-_", "b64": dlpB62 + "+/", "b62": dlpB62,
		"hex": "0123456789abcdef", "b32upper": "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567",
	}
	// Extra characters a value of the set may contain although a made-up value never uses them.
	dlpAlso = map[string]string{"b64": "=", "hex": "ABCDEF"}
	// Prefixes that ordinary text starts with. A rule anchored on one of them (or on a word of them with punctuation
	// around it) is refused together with its whole section.
	dlpBroad = dlpWordSet("http https ftp ws wss file data mailto tel javascript about blob urn bearer basic token tokens secret secrets password passwd " + "apikey api_key api-key key keys auth authorization session cookie user users admin test tests null true false undefined function return class " + "const import export select insert update delete from where error errors message content application text json html xml doctype script style " + "width height color title name value type www com charset utf-8 static assets public private default index http: https: data: text/ id uuid " + "href src link meta body head div span form input button label table image img video audio font the and for with this that " +
		// names of fields and path parts that the answers of a login or an API carry
		"access_token refresh_token id_token token_type expires_in expires_at csrf csrftoken csrf_token xsrf xsrf_token sessionid session_id sid jwt " +
		"nonce state code scope email username login logout account accounts profile phone address client_id client_secret redirect_uri grant_type " +
		"api_secret secret_key access_key private_key public_key signature hash result results status success item items list page next cursor total " +
		"count created_at updated_at timestamp description url uri path version api api/v1 api/v2 api/v3 v1 v2 v3 rest graphql oauth oauth2 callback " +
		"redirect")
	// What one response may cost at most, whatever a policy says: name -> lowest, fixed maximum, value in force
	// when the operator names none (Options.DLPLimits). A policy can lower a limit, never raise it.
	dlpLimits = map[string][3]int64{
		"budget_us": {100, 10000, 2000},       // processor time spent on one response, in microseconds
		"max_scan":  {1024, 4194304, 1048576}, // bytes of one response that are looked at
	}
	// The kinds of content a policy may name. An entry of a policy outside them is left out; the operator can add
	// kinds locally (Options.DLPContentTypes).
	dlpCTMay        = []string{"text/", "application/json", "application/xml", "application/x-ndjson", "application/ld+json", "application/problem+json", "application/yaml", "application/x-yaml", "application/xhtml+xml"}
	dlpBroadSchemes = dlpWordSet("http https ftp ftps ws wss file data mailto tel javascript about blob urn chrome git ssh")
	dlpSets         = map[string]*[256]uint8{}
	dlpAlnum        = dlpTable(dlpB62)
	dlpB64          = dlpTable(dlpB62 + "+/")
	dlpClass        [256]uint8 // 1 lower, 2 upper, 4 digit, 8 anything else
	dlpURIEnd       [256]uint8 // bytes after "scheme://" that end the part a password can be in
	dlpBinary       [256]uint8 // control characters, and bytes that never occur in UTF-8
	// Bytes before a digit that rule out a card number: letters, digits and . - _ / = + # % & (a decimal, an identifier, a path, a query).
	dlpNotBeforeCard = dlpTable(dlpB62 + ".-_/=+#%&")
	dlpPEMBegin      = []byte("-----BEGIN ")
	dlpPEMEnd        = []byte("-----END ")
	dlpPEMLabel      = []byte("PRIVATE KEY")
	dlpPEMHeadEnd    = []byte("PRIVATE KEY-----")
	// Bytes a value can go on with after a piece of it was let go (see dlpEngine.release). (A prefixed value goes on in
	// the characters its rule names, a key block has rules of its own (dlpPEMGo), a card number never goes on, a value
	// from the environment is known.)
	dlpGoesOn = func() *[256]uint8 {
		const ends = "\"'<>\\`@,;&(){}[]"
		other := &[256]uint8{}
		for c := 33; c < 127; c++ {
			other[c] = 1
		}
		for i := 0; i < len(ends); i++ {
			other[ends[i]] = 0
		}
		return other
	}()
)

const (
	dlpPEMLine = 24  // a line of a key block shorter than this counts only as the last one
	dlpPEMOpen = 80  // a line longer than any line of a key block is replaced before its end has been seen
	dlpPEMWait = 120 // more bytes than this never wait for the next piece
)

// dlpPEMGo reads key material that follows a first part that went out (see dlpEngine.release). Only lines of base64
// characters are replaced, and a line counts only when its end has been seen: a line end (CR, LF, or the two
// characters \n, \r of a key inside a JSON string). A line shorter than dlpPEMLine characters counts only as the last
// one, with the END line after it. A space, a hyphen, a dot or any other character ends the continuation, and the
// line it stands on stays as written: the sentence after an example key, an example cut short, and the END line are
// not key material. A line whose end is not in the piece waits for the next piece (ct.waitAt; ct.last when it is a
// short line that has ended), unless it is longer than any line of a key block (dlpPEMOpen): then it is replaced as
// it comes. dry reads bytes that have gone out already: nothing waits. letGo reads what waited when the wait has
// ended: a line of which dlpPEMLine characters have been read is replaced as far as it has come; a shorter start of
// a line, and more of a line that began as written (ct.clear), goes out as written, and the rest of that line with
// it. Positions of the bytes to replace are added
// to ranges in pairs. Returns how many bytes of buf were read as key material; ct.stop says that the continuation
// is over.
func dlpPEMGo(ct *dlpCont, buf []byte, from, lim int, final, dry, letGo bool, ranges []int) (int, []int) {
	ln, skip, esc, pad := ct.ln, ct.skip, ct.esc, ct.pad
	rs, cnt := -1, 0 // where the line being read starts in this piece (-1: nothing of it has been read)
	ss, se := -1, -1 // a short line that has ended, and where it ended
	stopAt := -1
	ct.waitAt, ct.stop, ct.last = -1, false, false
scan:
	for j := from; j < lim; j++ {
		b := buf[j]
		end := -1 // this byte ends a line: where the line's characters end
		switch {
		case esc:
			esc = false
			switch {
			case b == 'n' || b == 'r':
				end = from
				if j > from {
					end = j - 1
				}
			case b == '/' && !pad && ss < 0:
				if rs < 0 {
					rs = j + 1
					if j > from {
						rs = j - 1
					}
				}
				cnt++
				continue
			default:
				stopAt = from
				if j > from {
					stopAt = j - 1
				}
				break scan
			}
		case b == '\\':
			esc = true
			continue
		case b == '\n' || b == '\r':
			end = j
		}
		if end >= 0 {
			if rs >= 0 && !skip {
				if ln+cnt >= dlpPEMLine {
					ranges = append(ranges, rs, end)
				} else {
					ss, se = rs, end
				}
			}
			rs, cnt, ln, skip, pad, ct.clear = -1, 0, 0, false, false, false
			continue
		}
		if ss >= 0 {
			// after a short line only the END line can follow
			if b == '-' {
				ranges = append(ranges, ss, se)
				ss = -1
			}
			stopAt = j
			break
		}
		if dlpB64[b] == 1 && !pad {
			if rs < 0 {
				rs = j
			}
			cnt++
			continue
		}
		if b == '=' {
			if rs < 0 {
				rs = j
			}
			pad = true
			continue
		}
		stopAt = j
		break
	}
	if stopAt >= 0 {
		// not key material: the line stays as written, and the rules look at it again
		ct.stop = true
		if rs >= 0 && rs < stopAt {
			stopAt = rs
		}
		if ss >= 0 && ss < stopAt {
			return ss, ranges
		}
		return stopAt, ranges
	}
	open := lim
	if esc {
		open = lim - 1
	}
	if lim < len(buf) {
		// the longest key that is followed has been read
		ct.stop = true
		if rs >= 0 && !skip && rs < lim {
			return rs, ranges
		}
		return lim, ranges
	}
	if rs >= 0 && !skip && !dry {
		need := dlpPEMOpen
		if letGo {
			need = dlpPEMLine
		}
		if ln+cnt >= need && !(letGo && ct.clear) {
			ranges = append(ranges, rs, open)
		} else if letGo {
			skip = true
		} else if !final {
			ct.waitAt = rs
			if rs > lim {
				ct.waitAt = lim
			}
			esc, pad, cnt = false, false, 0
		}
	} else if ss >= 0 && !final && !letGo {
		ct.waitAt, ct.last, esc = ss, true, false
	}
	// What waits is never more than a line and a half: beyond that it is not a line of a key block.
	if ct.waitAt >= 0 && lim-ct.waitAt > dlpPEMWait {
		at := ct.waitAt
		ct.waitAt, ct.stop = -1, true
		return at, ranges
	}
	if dry {
		ct.clear = ln+cnt > 0 // the line that was being written when the wait ended began as written
	}
	ct.ln, ct.skip, ct.esc, ct.pad = ln+cnt, skip, esc, pad
	if ct.waitAt >= 0 {
		return ct.waitAt, ranges
	}
	return lim, ranges
}

func dlpWordSet(words string) map[string]struct{} {
	m := map[string]struct{}{}
	for _, w := range strings.Split(words, " ") {
		m[w] = struct{}{}
	}
	return m
}

func dlpTable(chars string) *[256]uint8 {
	var t [256]uint8
	for i := 0; i < len(chars); i++ {
		t[chars[i]] = 1
	}
	return &t
}

func init() {
	for k, v := range dlpAlphabets {
		dlpSets[k] = dlpTable(v + dlpAlso[k])
	}
	for c := 0; c < 256; c++ {
		switch {
		case c >= 'a' && c <= 'z':
			dlpClass[c] = 1
		case c >= 'A' && c <= 'Z':
			dlpClass[c] = 2
		case c >= '0' && c <= '9':
			dlpClass[c] = 4
		default:
			dlpClass[c] = 8
		}
		if c <= 32 || c >= 127 || strings.IndexByte("\"'<>\\`/?#", byte(c)) >= 0 {
			dlpURIEnd[c] = 1
		}
		if (c < 32 && c != 9 && c != 10 && c != 12 && c != 13 && c != 27) || c == 0xc0 || c == 0xc1 || c >= 0xf5 {
			dlpBinary[c] = 1
		}
		if c >= 128 {
			dlpNotBeforeCard[c] = 1
		}
	}
}

func dlpPrintable(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// DLPAnchorIsTooBroad reports whether a literal prefix is too common in ordinary text to anchor a response rule on.
func DLPAnchorIsTooBroad(anchor string) bool {
	a := anchor
	if len(a) < 4 || len(a) > 32 || !dlpPrintable(a) {
		return true
	}
	lowerDigits, alnum, same, digits := true, 0, true, true
	for i := 0; i < len(a); i++ {
		c := a[i]
		// A quote, a colon, a slash, a bracket, an equals sign: the prefix is shaped like a field name, a path or
		// markup, not like the start of a value.
		if !(dlpAlnum[c] == 1 || c == '_' || c == '.' || c == '+' || c == '-') {
			return true
		}
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
			lowerDigits = false
		}
		if dlpAlnum[c] == 1 {
			alnum++
		}
		if c != a[0] {
			same = false
		}
		if c < '0' || c > '9' {
			digits = false
		}
	}
	if (lowerDigits && len(a) < 6) || alnum < 3 || same || digits {
		return true
	}
	if strings.HasPrefix(a, "eyJ") { // the start of every signed web token: never matched by shape
		return true
	}
	low := strings.ToLower(a)
	core := strings.TrimFunc(low, func(r rune) bool { return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')) })
	_, b1 := dlpBroad[low]
	_, b2 := dlpBroad[core]
	return b1 || b2
}

type dlpRule struct {
	ID, Kind, Class, Act string
	Anchor, Charset      string
	Min, Max             int
	Schemes              []string
}

// DLPSection is a `dlp` policy section that passed the checks.
type DLPSection struct {
	Mode     string
	CT       []string
	MaxScan  int
	BudgetUS int
	Skip     []string
	Salt     string
	Rules    []dlpRule
	Dropped  int
}

// RuleNames lists the rules that are in use as "id:kind:action".
func (d *DLPSection) RuleNames() []string {
	out := make([]string, 0, len(d.Rules))
	for _, r := range d.Rules {
		out = append(out, r.ID+":"+r.Kind+":"+r.Act)
	}
	return out
}

// validateDLP checks the `dlp` section. A rule of a kind, action, character set or scheme this release does not know
// is left out (so later releases can add some); anything malformed, too many rules, a prefix that ordinary text
// starts with or a length outside the limits rejects the whole section.
func validateDLP(sec any, _ int64) (any, string) {
	m, ok := sec.(map[string]any)
	if !ok {
		return nil, "bad_type"
	}
	mode, _ := m["mode"].(string)
	if mode != "off" && mode != "detect" && mode != "swap" {
		return nil, "bad_mode"
	}
	out := &DLPSection{Mode: mode, CT: append([]string{}, dlpCTDefault...), MaxScan: 1048576, BudgetUS: 2000, Skip: []string{}, Rules: []dlpRule{}}
	if v, has := m["ct"]; has {
		list, ok := v.([]any)
		if !ok || len(list) > 16 {
			return nil, "bad_ct"
		}
		out.CT = []string{}
		for _, x := range list {
			s, ok := x.(string)
			if !ok || !dlpCTRx.MatchString(s) {
				return nil, "bad_ct"
			}
			out.CT = append(out.CT, s)
		}
	}
	if v, has := m["max_scan"]; has {
		n, ok := policyInt(v, 1024, 16777216)
		if !ok {
			return nil, "bad_limit"
		}
		out.MaxScan = int(n)
	}
	if v, has := m["budget_us"]; has {
		n, ok := policyInt(v, 100, 50000)
		if !ok {
			return nil, "bad_limit"
		}
		out.BudgetUS = int(n)
	}
	if v, has := m["skip_prefixes"]; has {
		list, ok := v.([]any)
		if !ok || len(list) > 32 {
			return nil, "bad_prefix"
		}
		for _, x := range list {
			s, ok := x.(string)
			if !ok || len(s) > 128 || s == "" || s[0] != '/' || (len(s) > 1 && !dlpPrintable(s[1:])) {
				return nil, "bad_prefix"
			}
			out.Skip = append(out.Skip, strings.ToLower(s))
		}
	}
	if v, has := m["salt"]; has {
		s, ok := v.(string)
		if !ok || !dlpSaltRx.MatchString(s) {
			return nil, "bad_salt"
		}
		out.Salt = s
	}
	var rules []any
	if v, has := m["rules"]; has {
		if rules, ok = v.([]any); !ok {
			return nil, "bad_type"
		}
	}
	if len(rules) > dlpMaxRules {
		return nil, "too_many"
	}
	ids, anchors, single := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, raw := range rules {
		r, ok := raw.(map[string]any)
		if !ok {
			return nil, "bad_rule"
		}
		id, ok1 := r["id"].(string)
		kind, ok2 := r["kind"].(string)
		act, ok3 := r["act"].(string)
		if !ok1 || !ok2 || !ok3 || !dlpIDRx.MatchString(id) {
			return nil, "bad_rule"
		}
		class := "secret"
		if v, has := r["class"]; has {
			c, ok := v.(string)
			if !ok || !policyNameRx.MatchString(c) {
				return nil, "bad_rule"
			}
			if c != "" {
				class = c
			}
		}
		if ids[id] {
			return nil, "dup_id"
		}
		ids[id] = true
		rule := dlpRule{ID: id, Kind: kind, Class: class, Act: act}
		known := act == "detect" || act == "swap" || act == "mask"
		switch kind {
		case "prefix_token", "fixed_token":
			anchor, ok1 := r["anchor"].(string)
			charset, ok2 := r["charset"].(string)
			if !ok1 || !ok2 {
				return nil, "bad_rule"
			}
			if len(anchor) < 4 || len(anchor) > 32 || !dlpPrintable(anchor) {
				return nil, "bad_anchor"
			}
			if DLPAnchorIsTooBroad(anchor) {
				return nil, "broad_anchor"
			}
			// Lengths count the whole value, prefix included, and leave at least 8 characters after the prefix.
			loKey, hiKey := "min", "max"
			if kind == "fixed_token" {
				loKey, hiKey = "len", "len"
			}
			lo, okLo := policyInt(r[loKey], 16, dlpTokenMax)
			if !okLo {
				return nil, "bad_length"
			}
			hi, okHi := policyInt(r[hiKey], lo, dlpTokenMax)
			if !okHi || int(lo) < len(anchor)+8 {
				return nil, "bad_length"
			}
			if anchors[anchor] {
				return nil, "dup_anchor"
			}
			anchors[anchor] = true
			if _, has := dlpAlphabets[charset]; !known || !has {
				out.Dropped++
				continue
			}
			rule.Anchor, rule.Charset, rule.Min, rule.Max = anchor, charset, int(lo), int(hi)
		case "uri_password":
			list, ok := r["schemes"].([]any)
			if !ok || len(list) < 1 || len(list) > 16 {
				return nil, "bad_rule"
			}
			for _, x := range list {
				sc, ok := x.(string)
				if !ok || !dlpSchemeRx.MatchString(sc) {
					return nil, "bad_rule"
				}
				if _, broad := dlpBroadSchemes[sc]; broad {
					return nil, "broad_anchor"
				}
				if anchors[sc+"://"] {
					return nil, "dup_anchor"
				}
				anchors[sc+"://"] = true
				rule.Schemes = append(rule.Schemes, sc)
			}
			if !known {
				out.Dropped++
				continue
			}
		case "pem_block", "luhn_card", "vault":
			if single[kind] {
				return nil, "dup_rule"
			}
			single[kind] = true
			if !known {
				out.Dropped++
				continue
			}
			if kind == "luhn_card" && act == "swap" { // a card number is only ever counted or masked
				rule.Act = "mask"
			}
		default:
			// "checksum_id" (no scheme implemented in this release) and kinds added later.
			out.Dropped++
			continue
		}
		out.Rules = append(out.Rules, rule)
	}
	return out, ""
}

// dlpVault holds values taken from the process environment for the `vault` rule. It is only ever reached through a
// pointer, so nothing that prints or serialises an engine shows them.
type dlpVault struct {
	values  [][]byte
	refused int
}

// A named variable is still left out when its name says the value is public or is not a secret at all (a publishable
// or site key, a client id, a name, a path, an address), or when the value starts like a publishable key.
var (
	dlpEnvNotRx  = regexp.MustCompile(`(?i)PUBLIC|PUBLISHABLE|SITE_?KEY|ANON|CLIENT_?ID|^(?:VITE|REACT_APP|GATSBY)_|(?:^|_)(?:ID|NAME|REALM|PATH|URL)(?:_|$)`)
	dlpEnvNameRx = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
)

// dlpEnvNames reads Options.DLPEnv: the names of the variables, never "all of them".
func dlpEnvNames(given []string) (names []string, all bool) {
	if len(given) == 1 {
		switch strings.ToLower(strings.TrimSpace(given[0])) {
		case "1", "true", "on", "yes", "all", "*":
			return nil, true
		}
	}
	seen := map[string]bool{}
	for _, x := range given {
		x = strings.TrimSpace(x)
		if dlpEnvNameRx.MatchString(x) && !seen[x] && len(names) < dlpVaultMax {
			seen[x] = true
			names = append(names, x)
		}
	}
	return names, false
}

func (*dlpVault) String() string               { return "[vault]" }
func (*dlpVault) GoString() string             { return "[vault]" }
func (*dlpVault) MarshalJSON() ([]byte, error) { return []byte(`"[vault]"`), nil }

// newDLPVault takes the values of the named variables out of `NAME=value` lines (os.Environ), `extra` values first.
func newDLPVault(environ []string, names []string, extra ...string) *dlpVault {
	v := &dlpVault{}
	seen := map[string]bool{}
	take := func(s string) {
		if len(s) < dlpVaultMinLen || len(s) > dlpTokenMax || seen[s] || len(v.values) >= dlpVaultMax || !dlpPrintable(s) {
			return
		}
		if s[0] == '/' || s[0] == '.' || s[0] == '~' || strings.Contains(s, "://") {
			return
		}
		var distinct [256]bool
		n := 0
		for i := 0; i < len(s); i++ {
			if !distinct[s[i]] {
				distinct[s[i]] = true
				n++
			}
		}
		if n < 10 {
			return
		}
		seen[s] = true
		v.values = append(v.values, []byte(s))
	}
	for _, s := range extra {
		take(s)
	}
	type kv struct{ k, v string }
	var vars []kv
	for _, line := range environ {
		if i := strings.IndexByte(line, '='); i > 0 {
			vars = append(vars, kv{line[:i], line[i+1:]})
		}
	}
	sort.SliceStable(vars, func(i, j int) bool { return vars[i].k < vars[j].k })
	named := map[string]bool{}
	for _, n := range names {
		named[n] = true
	}
	for _, e := range vars {
		if !named[e.k] || e.v == "" {
			continue
		}
		if dlpEnvNotRx.MatchString(e.k) || strings.HasPrefix(e.v, "pk_") {
			v.refused++
			continue
		}
		take(e.v)
	}
	return v
}

const (
	dlpNo = iota
	dlpNeed
	dlpHit
)

const (
	dlpTPrefix = iota
	dlpTFixed
	dlpTURI
	dlpTPEM
	dlpTVault
	dlpTCard
)

type dlpEnt struct {
	a      []byte
	typ    int
	rule   *dlpRule
	set    *[256]uint8
	mixed  bool
	canary bool
	alpha  string
}

// dlpCardEnt stands for the candidate of a card number that waits for more bytes (it has no entry of its own: its rule
// is the engine's luhn rule).
var dlpCardEnt = &dlpEnt{typ: dlpTCard}

// dlpCont is what is kept of a value whose first part went out when the wait for the rest ended (see
// dlpEngine.release): the part of the value that comes in the next piece is replaced as well.
type dlpCont struct {
	rule  *dlpRule
	ok    *[256]uint8 // the bytes the value can go on with
	alpha string      // the filler comes from this alphabet
	mask  bool        // `*` instead of a made-up value
	have  int         // how much of the value has been seen
	min   int         // the shortest value of the rule (prefix and fixed rules; 0 for the others)
	left  int         // how many more bytes at most
	rest  []byte      // a value from the environment is known: only its own remaining bytes are replaced (nil for the others)
	at    int         // where in rest the next byte is
	esc   bool        // the byte before is a backslash: the next byte stays (a line end inside a JSON string)
	// a key block (see dlpPEMGo)
	pem    bool
	ln     int  // characters of the line being read that earlier pieces held
	skip   bool // the line being read began to go out as written: the rest of it does too
	pad    bool // padding was read on this line
	clear  bool // the line being read began to go out as written before it counted as key material
	waitAt int  // where a line that has only just begun starts: it waits for the next piece
	stop   bool
	last   bool // what waits is a short line that has ended
}

// dlpEngine is a policy section made ready for use. It is only ever reached through a pointer.
type dlpEngine struct {
	mode    string
	swap    bool
	ct      []string
	skip    []string
	maxScan int
	budget  time.Duration
	rules   int
	salt    string
	key     []byte
	pfxU    []byte
	sh      *Shield
	first   [256]uint8 // 1: a rule starts with this byte, 2: a digit (card numbers), 4: not text
	pair    [65536]uint8
	byFirst [256][]*dlpEnt
	luhn    *dlpRule
	fillMu  sync.Mutex
	fill    map[string][]byte
	clock   func() time.Duration // tests only: the clock of the responses that follow
}

func (*dlpEngine) String() string   { return "[dlp]" }
func (*dlpEngine) GoString() string { return "[dlp]" }

type dlpFound struct {
	rule, class, act string
	n                int
}

// dlpState is one response. `tail` is the last four bytes passed on (context for the checks at the start of a piece).
type dlpState struct {
	ip      string
	clock   func() time.Duration
	carry   []byte
	held    *dlpEnt  // the candidate that waits in carry
	cont    *dlpCont // a value whose first part was let go: what follows of it is replaced
	tail    [4]byte
	scanned int
	spent   time.Duration
	done    bool
	changed bool
	found   []dlpFound
	partial int
	why     string
	counted bool
	ms, me  int // the span of the last hit, and where to go on
	mnext   int
	digits  [20]uint8
	sizes   [8]uint8
	ranges  []int // where the rest of a key block is replaced in the piece at hand (kept to be used again)
}

func (s *Shield) dlpBuild(v *DLPSection, mode string, vault *dlpVault) *dlpEngine {
	s.dlpKeyOnce.Do(func() {
		mac := hmac.New(sha256.New, s.ck)
		mac.Write([]byte("redme-shield/v1/dlp-fill"))
		s.dlpKey = mac.Sum(nil)
	})
	// The lower of what the policy says and what is allowed here; a kind of content outside the allowed ones is left out.
	maxScan, budgetUS := int64(v.MaxScan), int64(v.BudgetUS)
	if lim := s.dlpLimitsLocal["max_scan"]; lim > 0 && maxScan > lim {
		maxScan = lim
	}
	if lim := s.dlpLimitsLocal["budget_us"]; lim > 0 && budgetUS > lim {
		budgetUS = lim
	}
	ct := []string{}
	for _, x := range v.CT {
		for _, m := range s.dlpCTMay {
			if strings.HasPrefix(x, m) {
				ct = append(ct, x)
				break
			}
		}
	}
	e := &dlpEngine{mode: mode, swap: mode == "swap", ct: ct, maxScan: int(maxScan), budget: time.Duration(budgetUS) * time.Microsecond,
		rules: len(v.Rules), salt: v.Salt, key: s.dlpKey, pfxU: []byte(s.pfxU), sh: s, fill: map[string][]byte{}}
	seenSkip := map[string]bool{}
	for _, p := range append(append([]string{}, v.Skip...), s.dlpAllow...) {
		if !seenSkip[p] {
			seenSkip[p] = true
			e.skip = append(e.skip, p)
		}
	}
	add := func(ent *dlpEnt) {
		b := ent.a[0]
		e.byFirst[b] = append(e.byFirst[b], ent)
		e.first[b] |= 1
		e.pair[int(b)<<8|int(ent.a[1])] = 1
	}
	var anchored []*dlpEnt
	for i := range v.Rules {
		r := &v.Rules[i]
		switch r.Kind {
		case "vault":
			if vault != nil {
				// An environment value is counted; it is replaced only where the operator asked for that as well.
				vr := r
				if !s.dlpEnvSwap {
					c := *r
					c.Act = "detect"
					vr = &c
				}
				for _, val := range vault.values {
					add(&dlpEnt{a: val, typ: dlpTVault, rule: vr})
				}
			}
		case "prefix_token", "fixed_token":
			typ := dlpTPrefix
			if r.Kind == "fixed_token" {
				typ = dlpTFixed
			}
			anchored = append(anchored, &dlpEnt{a: []byte(r.Anchor), typ: typ, rule: r, set: dlpSets[r.Charset], mixed: r.Charset != "hex" && r.Charset != "b32upper",
				canary: r.Charset == "b64url" || r.Charset == "alnum_dash_us", alpha: dlpAlphabets[r.Charset]})
		case "uri_password":
			for _, sc := range r.Schemes {
				anchored = append(anchored, &dlpEnt{a: []byte(sc + "://"), typ: dlpTURI, rule: r})
			}
		case "pem_block":
			anchored = append(anchored, &dlpEnt{a: dlpPEMBegin, typ: dlpTPEM, rule: r})
		case "luhn_card":
			e.luhn = r
		}
	}
	// Exact values first, then the longest prefix first; the order rules were given in breaks ties.
	sort.SliceStable(anchored, func(i, j int) bool { return len(anchored[i].a) > len(anchored[j].a) })
	for _, ent := range anchored {
		add(ent)
	}
	if e.luhn != nil {
		for c := '0'; c <= '9'; c++ {
			e.first[c] |= 2
		}
	}
	for c := 0; c < 256; c++ {
		if dlpBinary[c] == 1 {
			e.first[c] = 4
		}
	}
	return e
}

func (e *dlpEngine) begin(ip string, clock func() time.Duration) *dlpState {
	if clock == nil {
		clock = e.clock
	}
	if clock == nil {
		t0 := time.Now()
		clock = func() time.Duration { return time.Since(t0) }
	}
	return &dlpState{ip: ip, clock: clock}
}

// filler: deterministic for (salt, rule, length); the value being replaced is never an input.
func (e *dlpEngine) filler(rule *dlpRule, n int, alpha string) []byte {
	k := rule.ID + "|" + strconv.Itoa(n) + "|" + strconv.Itoa(len(alpha))
	e.fillMu.Lock()
	defer e.fillMu.Unlock()
	if out, ok := e.fill[k]; ok {
		return out
	}
	out := make([]byte, n)
	for pos, ctr := 0, 0; pos < n; ctr++ {
		mac := hmac.New(sha256.New, e.key)
		mac.Write([]byte(e.salt + "|" + rule.ID + "|" + strconv.Itoa(n) + "|" + strconv.Itoa(ctr)))
		blk := mac.Sum(nil)
		for j := 0; j < 32 && pos < n; j++ {
			out[pos] = alpha[int(blk[j])%len(alpha)]
			pos++
		}
	}
	if len(e.fill) >= 256 {
		e.fill = map[string][]byte{}
	}
	e.fill[k] = out
	return out
}

// back: byte k places before position i (k >= 1), 0 when there is none.
func (st *dlpState) back(buf []byte, i, k int) byte {
	p := i - k
	if p >= 0 {
		return buf[p]
	}
	if p >= -4 {
		return st.tail[4+p]
	}
	return 0
}

func dlpMatchAnchor(buf []byte, i, n int, final bool, a []byte) int {
	have := n - i
	m := len(a)
	if have < m {
		m = have
	}
	for k := 1; k < m; k++ {
		if buf[i+k] != a[k] {
			return dlpNo
		}
	}
	if have < len(a) {
		if final {
			return dlpNo
		}
		return dlpNeed
	}
	return dlpHit
}

func (e *dlpEngine) token(st *dlpState, buf []byte, i, n int, final bool, ent *dlpEnt) int {
	if r := dlpMatchAnchor(buf, i, n, final, ent.a); r != dlpHit {
		return r
	}
	set := ent.set
	p := st.back(buf, i, 1)
	if dlpAlnum[p] == 1 || set[p] == 1 {
		return dlpNo
	}
	limit := i + ent.rule.Max
	j := i + len(ent.a)
	classes := uint8(0)
	for j < n && j <= limit && set[buf[j]] == 1 {
		classes |= dlpClass[buf[j]]
		j++
	}
	if j > limit {
		return dlpNo // longer than any value of this rule
	}
	if j == n && !final {
		return dlpNeed
	}
	if j-i < ent.rule.Min {
		return dlpNo
	}
	// A real key mixes letters and digits; a word or an identifier made of letters only is not one.
	if ent.mixed && !(classes&4 != 0 && classes&3 != 0) {
		return dlpNo
	}
	st.ms, st.me, st.mnext = i, j, j
	return dlpHit
}

func (e *dlpEngine) uri(st *dlpState, buf []byte, i, n int, final bool, ent *dlpEnt) int {
	if r := dlpMatchAnchor(buf, i, n, final, ent.a); r != dlpHit {
		return r
	}
	p := st.back(buf, i, 1)
	if dlpAlnum[p] == 1 || p == '+' || p == '-' || p == '.' {
		return dlpNo
	}
	s := i + len(ent.a)
	stop := s + dlpURISpan
	if stop > n {
		stop = n
	}
	j, colon, last := s, -1, -1
	for ; j < stop; j++ {
		b := buf[j]
		if dlpURIEnd[b] == 1 {
			break
		}
		if b == ':' {
			if colon < 0 {
				colon = j
			}
		} else if b == '@' {
			last = j
		}
	}
	if j == n && j-s < dlpURISpan && !final {
		return dlpNeed
	}
	if last < 0 || colon < 0 || colon > last {
		return dlpNo
	}
	// The password ends at the @ that has a host after it. In a list of hosts a later @ belongs to another host, so the
	// first such @ is tried first; a password can hold an @ itself, so the last @ is tried after it.
	at := dlpURIAt(buf, colon, j)
	if at >= 0 && at != last && !dlpPassword(buf, colon, at, j, dlpURISpan) {
		at = -1
	}
	if at < 0 {
		at = last
		if !dlpPassword(buf, colon, at, j, 128) {
			return dlpNo
		}
	} else if at == last && !dlpPassword(buf, colon, at, j, dlpURISpan) {
		return dlpNo
	}
	st.ms, st.me, st.mnext = colon+1, at, at
	return dlpHit
}

// dlpPassword: the bytes between colon and at read like a password: 8 to max bytes, no placeholder, no plain word, and
// something after the @.
func dlpPassword(buf []byte, colon, at, j, max int) bool {
	ln := at - colon - 1
	if at+1 >= j || ln < 8 || ln > max {
		return false
	}
	switch buf[colon+1] {
	case '$', '{', '%', '[', '*', '(': // a placeholder: $VAR {x} %s [x] *** (x)
		return false
	}
	if ln > 128 {
		// so long, it may be a list of hosts with a user name at its end: a port is one to five digits and then
		// anything but a letter or a digit
		d := colon + 1
		for d < at && d-colon <= 6 && buf[d] >= '0' && buf[d] <= '9' {
			d++
		}
		if d > colon+1 && d-colon <= 6 && dlpAlnum[buf[d]] == 0 {
			return false
		}
	}
	if ln < 16 {
		classes := uint8(0)
		for k := colon + 1; k < at; k++ {
			classes |= dlpClass[buf[k]]
		}
		if classes == 1 || classes == 2 || classes == 4 || classes == 8 { // a plain word
			return false
		}
	}
	return true
}

// dlpURIAt: the @ that ends the user name and password of an address: the first one after colon with a host after it
// (a name, or an address in brackets) and then the end of the address, a port, or the next host of a list. -1 when
// there is none.
func dlpURIAt(buf []byte, colon, j int) int {
	for p := colon + 1; p < j; p++ {
		if buf[p] != '@' {
			continue
		}
		q := p + 1
		if q < j && buf[q] == '[' {
			q++
			for q < j && q-p <= 49 && buf[q] != ']' && buf[q] != '@' {
				q++
			}
			if q >= j || buf[q] != ']' {
				continue
			}
			q++
		} else {
			for q < j && (dlpAlnum[buf[q]] == 1 || buf[q] == '.' || buf[q] == '_' || buf[q] == '-') {
				q++
			}
			if q == p+1 {
				continue
			}
		}
		if q == j || buf[q] == ',' || buf[q] == ';' {
			return p
		}
		if buf[q] != ':' {
			continue
		}
		r := q + 1
		for r < j && r-q <= 5 && buf[r] >= '0' && buf[r] <= '9' {
			r++
		}
		if r > q+1 && (r == j || (dlpAlnum[buf[r]] == 0 && buf[r] != '@')) {
			return p
		}
	}
	return -1
}

func (e *dlpEngine) pem(st *dlpState, buf []byte, i, n int, final bool, ent *dlpEnt) int {
	if r := dlpMatchAnchor(buf, i, n, final, ent.a); r != dlpHit {
		return r
	}
	need := func() int {
		if final {
			return dlpNo
		}
		return dlpNeed
	}
	j := i + 11
	labelEnd := j + 49
	if labelEnd > n {
		labelEnd = n
	}
	for j < labelEnd && (buf[j] == ' ' || (buf[j] >= 'A' && buf[j] <= 'Z')) {
		j++
	}
	if j == n {
		return need()
	}
	if buf[j] != '-' || j-(i+11) < 11 || j-(i+11) > 48 || !bytes.Equal(buf[j-11:j], dlpPEMLabel) {
		return dlpNo
	}
	for k := 0; k < 5; k++ {
		if j+k >= n {
			return need()
		}
		if buf[j+k] != '-' {
			return dlpNo
		}
	}
	body := j + 5
	limit := i + dlpPEMMax
	// The end is looked for within the longest block that is looked at, never to the end of the piece.
	stop := limit + 9
	if stop > n {
		stop = n
	}
	end := bytes.Index(buf[body:stop], dlpPEMEnd)
	if end >= 0 {
		end += body
	}
	if end < 0 || end+9 > limit {
		if end < 0 && n < limit && !final {
			// Not complete yet. Give up early when what has arrived cannot be the body of a key.
			for k := body; k < n; k++ {
				b := buf[k]
				if !(dlpB64[b] == 1 || b == '=' || b == '\n' || b == '\r' || b == '\\' || b == ' ' || b == '-') {
					return dlpNo
				}
			}
			return dlpNeed
		}
		return dlpNo
	}
	chars := 0
	var first [8]byte
	for k := body; k < end; k++ {
		b := buf[k]
		if b == '\\' { // an escaped line break inside a JSON string
			k++
			continue
		}
		if dlpB64[b] == 1 {
			if chars < 8 {
				first[chars] = b
			}
			chars++
		} else if !(b == '=' || b == '\n' || b == '\r' || b == ' ') {
			return dlpNo
		}
	}
	// A body of 100 characters or more is a key. A shorter one (the keys of the short curves: 64 characters) is one
	// only when it is a whole key: see dlpKeyWhole.
	if chars < 100 && !(chars >= dlpPEMShort && dlpKeyWhole(first, chars)) {
		return dlpNo
	}
	st.ms, st.me, st.mnext = body, end, end
	return dlpHit
}

// dlpPEMShort is the shortest body of a key block that is looked at (and then only a whole structure).
const dlpPEMShort = 64

// dlpKeyWhole reports whether a base64 body of chars characters is a whole private key in the common wrapping
// (PKCS#8): its first eight characters say "a structure of exactly this many bytes, version 0 or 1, then the name of
// an algorithm" (version 1 is the same wrapping with room for the public key).
func dlpKeyWhole(first [8]byte, chars int) bool {
	var head [6]byte
	if n, err := base64.StdEncoding.Decode(head[:], first[:]); err != nil || n != 6 {
		return false
	}
	return head[0] == 0x30 && head[1] < 0x80 && int(head[1])+2 == chars*3/4 && head[2] == 0x02 && head[3] == 0x01 && (head[4] == 0x00 || head[4] == 0x01) && head[5] == 0x30
}

// card: a payment card number is 13 to 19 digits, alone or in groups divided by single spaces or hyphens, that
// passes the check-digit test. A bare number in JSON (an id, a timestamp) is not looked at.
func (e *dlpEngine) card(st *dlpState, buf []byte, i, n int, final bool) int {
	first := buf[i]
	if first < '2' || first > '6' || dlpNotBeforeCard[st.back(buf, i, 1)] == 1 {
		return dlpNo
	}
	j, digits, seps, nGroups, group := i, 0, 0, 0, uint8(0)
	sepCh := byte(0)
	groupsOK, same := true, true
	stop := i + 40
	if stop > n {
		stop = n
	}
scan:
	for ; j < stop; j++ {
		b := buf[j]
		switch {
		case b >= '0' && b <= '9':
			if digits >= 20 {
				return dlpNo
			}
			st.digits[digits] = b - '0'
			digits++
			if b != first {
				same = false
			}
			group++
		case b == ' ' || b == '-':
			if j+1 >= n {
				if !final {
					return dlpNeed
				}
				break scan
			}
			if nb := buf[j+1]; nb < '0' || nb > '9' {
				break scan
			}
			if sepCh != 0 && sepCh != b {
				groupsOK = false
			}
			sepCh = b
			if nGroups < 8 {
				st.sizes[nGroups] = group
			}
			nGroups++
			group = 0
			seps++
		default:
			break scan
		}
	}
	if j == n && !final {
		return dlpNeed
	}
	if j == i+40 && j < n {
		return dlpNo
	}
	if j < n {
		if b := buf[j]; dlpAlnum[b] == 1 || b == '_' || b >= 128 {
			return dlpNo
		}
	}
	if digits < 13 || digits > 19 || same {
		return dlpNo
	}
	if seps > 0 {
		if nGroups < 8 {
			st.sizes[nGroups] = group
		}
		nGroups++
		if !groupsOK || nGroups > 5 {
			return dlpNo
		}
		fours := true
		for k := 0; k < nGroups-1; k++ {
			if st.sizes[k] != 4 {
				fours = false
			}
		}
		last := st.sizes[nGroups-1]
		amex := nGroups == 3 && st.sizes[0] == 4 && st.sizes[1] == 6 && (st.sizes[2] == 5 || st.sizes[2] == 4)
		if !((fours && last >= 1 && last <= 4) || amex) {
			return dlpNo
		}
	} else {
		// No separators: a number right after `:`, `,` or `[` is a JSON number, not text.
		q := byte(0)
		for k := 1; k <= 4; k++ {
			q = st.back(buf, i, k)
			if q != ' ' && q != '\t' && q != '\n' && q != '\r' {
				break
			}
		}
		if q == ':' || q == ',' || q == '[' {
			return dlpNo
		}
	}
	sum, dbl := 0, false
	for k := digits - 1; k >= 0; k-- {
		d := int(st.digits[k])
		if dbl {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		dbl = !dbl
	}
	if sum%10 != 0 {
		return dlpNo
	}
	st.ms, st.me, st.mnext = i, j, j
	return dlpHit
}

// replacement returns the made-up bytes for a hit (nil when the value is only counted) and what was done.
func (e *dlpEngine) replacement(st *dlpState, buf []byte, ent *dlpEnt, rule *dlpRule, s, end int) ([]byte, string) {
	act := "detect"
	if e.swap {
		act = rule.Act
	}
	if act == "detect" {
		return nil, "detect"
	}
	n := end - s
	rep := make([]byte, n)
	copy(rep, buf[s:end])
	typ := dlpTCard
	if ent != nil {
		typ = ent.typ
	}
	if typ == dlpTCard {
		total, seen := 0, 0
		for _, b := range rep {
			if b >= '0' && b <= '9' {
				total++
			}
		}
		for k, b := range rep {
			if b >= '0' && b <= '9' {
				if seen >= 6 && seen < total-4 {
					rep[k] = '*'
				}
				seen++
			}
		}
		return rep, "mask"
	}
	if typ == dlpTPEM {
		var fill []byte
		if act != "mask" {
			fill = e.filler(rule, n, dlpAlphabets["b64"])
		}
		for k := 0; k < n; k++ {
			if rep[k] == '\\' {
				k++
				continue
			}
			if dlpB64[rep[k]] == 1 {
				if fill != nil {
					rep[k] = fill[k]
				} else {
					rep[k] = '*'
				}
			}
		}
		if act == "mask" {
			return rep, "mask"
		}
		return rep, "untracked"
	}
	head := 0
	if typ == dlpTPrefix || typ == dlpTFixed {
		head = len(ent.a)
	}
	body := n - head
	if act == "mask" {
		keep := 0
		if head > 0 {
			keep = 4
		}
		for k := head; k < n-keep; k++ {
			rep[k] = '*'
		}
		return rep, "mask"
	}
	alpha := dlpB62
	if head > 0 {
		alpha = ent.alpha
	}
	if body >= 37 && (head == 0 || ent.canary) {
		canary := e.sh.MintCanary(st.ip, "dlp")
		if len(canary) != 37 {
			return nil, "detect"
		}
		copy(rep[head:], canary)
		copy(rep[head+37:], e.filler(rule, body-37, alpha))
		return rep, "swap"
	}
	copy(rep[head:], e.filler(rule, body, alpha))
	return rep, "untracked"
}

// dlpSkip is the inner loop of the response check: the next position at or after i that needs a closer look, or n.
// One table lookup for nearly every byte of ordinary text.
func dlpSkip(buf []byte, i, n int, first *[256]uint8, pair *[65536]uint8, before byte) int {
	fast := n - 12
	for ; i < fast; i++ {
		b := buf[i]
		f := first[b]
		if f == 0 {
			continue
		}
		if f == 1 {
			if pair[int(b)<<8|int(buf[i+1])] != 0 {
				return i
			}
			continue
		}
		if f == 2 {
			// A card number starts with 2 to 6, is not part of a word, a decimal or a path, begins with four digits
			// and has a digit or a separator twelve places on.
			prev := before
			if i > 0 {
				prev = buf[i-1]
			}
			if b < '2' || b > '6' || dlpNotBeforeCard[prev] != 0 {
				continue
			}
			if first[buf[i+1]]&first[buf[i+2]]&first[buf[i+3]]&2 == 0 {
				continue
			}
			if c := buf[i+12]; first[c]&2 == 0 && c != ' ' && c != '-' {
				continue
			}
			return i
		}
		return i
	}
	for ; i < n; i++ {
		if first[buf[i]] != 0 {
			return i
		}
	}
	return n
}

// feed takes one piece of a response and returns the bytes to pass on now: the given slice itself when nothing was
// held or replaced, never a modified one (a copy is made before anything is replaced). `final` ends the response.
func (e *dlpEngine) feed(st *dlpState, chunk []byte, final bool) (out []byte) {
	if st.done {
		return chunk
	}
	raw := chunk
	defer func() {
		if recover() != nil {
			st.done, st.why, st.carry, st.held, st.cont = true, "error", nil, nil, nil
			out = raw
		}
	}()
	t0 := st.clock()
	buf := chunk
	own := false
	if len(st.carry) > 0 {
		if len(chunk) > 0 {
			buf = make([]byte, 0, len(st.carry)+len(chunk))
			buf = append(append(buf, st.carry...), chunk...)
		} else {
			buf = st.carry
		}
		raw, own, st.carry = buf, true, nil
	}
	if len(buf) == 0 {
		return buf
	}
	st.held = nil
	// The first part of a value went out when the wait for the rest ended (see release). What follows of that value is
	// replaced here, so that the two parts do not add up to the value.
	from := 0    // bytes read as the rest of a key block: the rules below do not look at them again
	waitAt := -1 // a line of a key block that has only just begun waits for the next piece
	if ct := st.cont; ct != nil && ct.pem {
		lim := len(buf)
		if ct.left < lim {
			lim = ct.left
		}
		var ranges []int
		from, ranges = dlpPEMGo(ct, buf, 0, lim, final, false, false, st.ranges[:0])
		if len(ranges) > 0 {
			if !own {
				buf = append([]byte(nil), buf...)
				own = true
			}
			var fill []byte
			if !ct.mask {
				fill = e.filler(ct.rule, from, ct.alpha)
			}
			for r := 0; r < len(ranges); r += 2 {
				for k := ranges[r]; k < ranges[r+1]; k++ {
					if buf[k] == '\\' {
						k++
					} else if dlpB64[buf[k]] == 1 {
						if fill != nil {
							buf[k] = fill[k]
						} else {
							buf[k] = '*'
						}
					}
				}
			}
			st.changed = true
		}
		st.ranges = ranges[:0]
		ct.left -= from
		waitAt = ct.waitAt
		if ct.stop || ct.left <= 0 {
			st.cont, waitAt = nil, -1
		}
	} else if ct != nil {
		lim := len(buf)
		if ct.left < lim {
			lim = ct.left
		}
		j := 0
		if ct.rest != nil {
			// A value the operator named is known: only its own remaining bytes are replaced.
			for j < lim && ct.at+j < len(ct.rest) && buf[j] == ct.rest[ct.at+j] {
				j++
			}
			ct.at += j
		} else {
			for j < lim && ct.ok[buf[j]] == 1 {
				j++
			}
		}
		open := j == len(buf) // the end of the value is not in this piece
		if j > 0 && (open || (ct.rest != nil && ct.at == len(ct.rest)) || (ct.rest == nil && ct.have+j >= ct.min)) {
			if !own {
				buf = append([]byte(nil), buf...)
				own = true
			}
			var fill []byte
			if !ct.mask {
				fill = e.filler(ct.rule, j, ct.alpha)
			}
			// White space stays, and so does a backslash with the byte after it (a line end inside a JSON string).
			for k := 0; k < j; k++ {
				if ct.esc {
					ct.esc = false
					continue
				}
				if buf[k] == '\\' {
					ct.esc = true
				} else if buf[k] > 32 {
					if fill != nil {
						buf[k] = fill[k]
					} else {
						buf[k] = '*'
					}
				}
			}
			st.changed = true
		}
		ct.have += j
		ct.left -= j
		if !open || ct.left <= 0 {
			st.cont = nil
		}
	}
	n := len(buf)
	asEnd := final
	// Past the size limit the rest of the response is not looked at.
	if st.scanned+n > e.maxScan {
		n = e.maxScan - st.scanned
		if n < 0 {
			n = 0
		}
		asEnd, st.done, st.why = true, true, "size"
	}
	if waitAt >= 0 && !st.done {
		n = waitAt
	}
	hold := -1
	check, looked := 16384, 0
	for i := dlpSkip(buf, from, n, &e.first, &e.pair, st.tail[3]); i < n; i = dlpSkip(buf, i+1, n, &e.first, &e.pair, st.tail[3]) {
		b := buf[i]
		f := e.first[b]
		if f == 4 {
			st.done, st.why = true, "binary"
			break
		}
		// The second byte of a rule; for a number, what stands before it and that four digits follow.
		if f&1 != 0 && i < n-1 && e.pair[int(b)<<8|int(buf[i+1])] == 0 {
			f &= 2
		}
		if f&2 != 0 {
			prev := st.tail[3]
			if i > 0 {
				prev = buf[i-1]
			}
			if dlpNotBeforeCard[prev] != 0 {
				f &= 1
			} else if i+3 < n && e.first[buf[i+1]]&e.first[buf[i+2]]&e.first[buf[i+3]]&2 == 0 {
				f &= 1
			}
		}
		if f == 0 {
			continue
		}
		// The time spent on this response is looked at every 16 KiB and every 32 candidates, inside a piece too.
		if looked++; i >= check || looked >= 32 {
			looked = 0
			check = i + 16384
			if st.spent+(st.clock()-t0) > e.budget {
				st.done, st.why = true, "budget"
				break
			}
		}
		res := dlpNo
		var ent *dlpEnt
		if f&1 != 0 {
			for _, cand := range e.byFirst[b] {
				ent = cand
				switch cand.typ {
				case dlpTVault:
					if res = dlpMatchAnchor(buf, i, n, asEnd, cand.a); res == dlpHit {
						st.ms, st.me, st.mnext = i, i+len(cand.a), i+len(cand.a)
					}
				case dlpTURI:
					res = e.uri(st, buf, i, n, asEnd, cand)
				case dlpTPEM:
					res = e.pem(st, buf, i, n, asEnd, cand)
				default:
					res = e.token(st, buf, i, n, asEnd, cand)
				}
				if res != dlpNo {
					break
				}
			}
		}
		if res == dlpNo && f&2 != 0 {
			ent = nil
			res = e.card(st, buf, i, n, asEnd)
		}
		if res == dlpNo {
			continue
		}
		if res == dlpNeed {
			hold = i
			if st.held = ent; ent == nil {
				st.held = dlpCardEnt
			}
			break
		}
		rule := e.luhn
		if ent != nil {
			rule = ent.rule
		}
		s, end, next := st.ms, st.me, st.mnext
		// A value this engine issued itself (a canary from a decoy or from an earlier swap) is left alone.
		mine := false
		if ent != nil && ent.typ != dlpTPEM && bytes.Contains(buf[s:end], e.pfxU) {
			windows := canaryMaxWindows
			mine = e.sh.canaryIn(string(buf[s:end]), &windows) != ""
		}
		if !mine {
			rep, act := e.replacement(st, buf, ent, rule, s, end)
			if rep != nil && len(rep) == end-s {
				if !own {
					buf = append([]byte(nil), buf...)
					own = true
				}
				copy(buf[s:end], rep)
				st.changed = true
			} else {
				act = "detect"
			}
			seen := false
			for k := range st.found {
				if st.found[k].rule == rule.ID && st.found[k].act == act {
					st.found[k].n++
					seen = true
					break
				}
			}
			if !seen {
				st.found = append(st.found, dlpFound{rule: rule.ID, class: rule.Class, act: act, n: 1})
			}
		}
		i = next - 1
		if i < s-1 {
			i = s - 1
		}
	}
	st.scanned += n
	st.spent += st.clock() - t0
	if !st.done && st.spent > e.budget {
		st.done, st.why = true, "budget"
	}
	if st.done || hold < 0 {
		hold = len(buf)
		if !st.done && waitAt >= 0 {
			hold = waitAt
		}
	}
	if hold < len(buf) {
		st.carry = append([]byte(nil), buf[hold:]...)
	}
	for k := hold - 4; k < hold; k++ {
		if k >= 0 {
			st.tail[0], st.tail[1], st.tail[2], st.tail[3] = st.tail[1], st.tail[2], st.tail[3], buf[k]
		}
	}
	return buf[:hold]
}

// release: what is still waiting goes out (the next piece did not come in time). It is looked at as if the response
// ended here, and when its rule replaces values, the rest of the value is replaced when it comes (see feed): a value
// written in two pieces with a pause between them does not go out whole. Fails open: whatever goes wrong, what was
// waiting goes out as it is.
func (e *dlpEngine) release(st *dlpState) (out []byte) {
	c, held := st.carry, st.held
	st.carry, st.held = nil, nil
	if len(c) == 0 {
		return c
	}
	defer func() {
		if recover() != nil {
			st.done, st.why, st.carry, st.held, st.cont = true, "error", nil, nil, nil
			out = c
		}
	}()
	st.partial++
	var rule *dlpRule
	if held != nil {
		if rule = held.rule; rule == nil {
			rule = e.luhn
		}
	}
	// The start of a line of a key block waited (see dlpPEMGo, letGo).
	if ct := st.cont; held == nil && ct != nil && ct.pem {
		if ct.last || st.done {
			st.cont = nil
		} else {
			_, ranges := dlpPEMGo(ct, c, 0, len(c), false, false, true, nil)
			if len(ranges) > 0 {
				var fill []byte
				if !ct.mask {
					fill = e.filler(ct.rule, len(c), ct.alpha)
				}
				for r := 0; r < len(ranges); r += 2 {
					for k := ranges[r]; k < ranges[r+1]; k++ {
						if c[k] == '\\' {
							k++
						} else if dlpB64[c[k]] == 1 {
							if fill != nil {
								c[k] = fill[k]
							} else {
								c[k] = '*'
							}
						}
					}
				}
				st.changed = true
			}
			if ct.left -= len(c); ct.stop || ct.left <= 0 {
				st.cont = nil
			}
		}
	}
	// Digits that waited are let go as they are: whether they are a card number depends on the digits still to come.
	if rule == nil || !e.swap || rule.Act == "detect" || st.done || held.typ == dlpTCard {
		for k := len(c) - 4; k < len(c); k++ {
			if k >= 0 {
				st.tail[0], st.tail[1], st.tail[2], st.tail[3] = st.tail[1], st.tail[2], st.tail[3], c[k]
			}
		}
		return c
	}
	st.carry = c
	out = e.feed(st, nil, true)
	if len(st.carry) > 0 {
		out = append(append([]byte(nil), out...), st.carry...)
		st.carry = nil
	}
	st.held = nil
	// What follows is replaced only when what waited is the start of a value beyond doubt: a piece that merely ends
	// with the first characters of a rule (a hyphen, the first letter of a prefix) is ordinary text.
	if !st.done && dlpStarted(held, c) {
		if held.typ == dlpTPEM {
			// What waited is read once more the way what follows will be read: when it already ends in something that
			// is not key material (a sentence, the END line), nothing follows.
			// A key block is followed as far as a whole one is looked at, no further.
			ct := &dlpCont{pem: true, rule: rule, alpha: dlpAlphabets["b64"], mask: rule.Act == "mask", left: dlpPEMMax - len(c), waitAt: -1}
			dlpPEMGo(ct, c, bytes.Index(c, dlpPEMHeadEnd)+len(dlpPEMHeadEnd), len(c), false, true, false, nil)
			if !ct.stop && !ct.last && ct.left > 0 {
				st.cont = ct
			}
			return out
		}
		ct := &dlpCont{rule: rule, ok: dlpGoesOn, alpha: dlpB62, mask: rule.Act == "mask", have: len(c), left: dlpURISpan,
			esc: len(c) > 0 && c[len(c)-1] == '\\' && !(len(c) > 1 && c[len(c)-2] == '\\')}
		if held.alpha != "" {
			ct.alpha = held.alpha
		}
		switch held.typ {
		case dlpTPrefix, dlpTFixed:
			// a prefixed value goes on in the characters its rule names, nothing else
			if held.set != nil {
				ct.ok = held.set
			}
			ct.min = rule.Min
			// as far as the longest value of the rule goes, no further
			if ct.left = rule.Max - len(c); ct.left < 0 {
				ct.left = 0
			}
		case dlpTVault:
			ct.rest, ct.at, ct.left = held.a, len(c), len(held.a)-len(c)
		}
		st.cont = ct
	}
	return out
}

// dlpStarted: the bytes that waited are the start of a value of this kind beyond doubt, not text that mentions one or
// begins like one: a key block with its first line, a line end and 32 characters of key material (small letters, capitals and digits among them); a prefixed value with
// its prefix and eight characters of more than one kind; a value the operator named with twelve characters (and not all
// of it); an address with eight characters of a password that is no plain word, port number or placeholder. A card
// number is never taken as begun: its check digit comes last.
func dlpStarted(held *dlpEnt, c []byte) bool {
	switch held.typ {
	case dlpTPEM:
		j := bytes.Index(c, dlpPEMHeadEnd)
		if j < 11 {
			return false
		}
		j += len(dlpPEMHeadEnd)
		body := j
		// the line end: CR, LF, or the two characters \r, \n of a key inside a JSON string
		for j < len(c) {
			if c[j] == '\r' || c[j] == '\n' {
				j++
			} else if c[j] == '\\' && j+1 < len(c) && (c[j+1] == 'n' || c[j+1] == 'r') {
				j += 2
			} else {
				break
			}
		}
		if j == body {
			return false
		}
		// key material mixes small letters, capitals and digits; a row of x, a hash in hex, a path or words do not
		k, classes := j, uint8(0)
		for k < len(c) && k-j < 128 && dlpB64[c[k]] == 1 {
			classes |= dlpClass[c[k]] & 7
			k++
		}
		return k-j >= 32 && classes == 7
	case dlpTVault:
		return len(c) >= 12 && len(c) < len(held.a)
	case dlpTPrefix, dlpTFixed:
		if len(c) < len(held.a)+8 {
			return false
		}
		// a word or a name in one kind of letter is not a value: two of lower case, upper case and digits are needed
		classes := uint8(0)
		for _, b := range c[len(held.a):] {
			classes |= dlpClass[b] & 7
		}
		return classes != 0 && classes&(classes-1) != 0
	case dlpTURI:
		at := bytes.Index(c, []byte("://"))
		// a host in brackets is an IPv6 address: the colons in it divide numbers, not a user name from a password
		if at < 0 || (at+3 < len(c) && c[at+3] == '[') {
			return false
		}
		colon := bytes.IndexByte(c[at+3:], ':')
		if colon < 0 {
			return false
		}
		colon += at + 3
		// with the @ in what waited, the password was whole and has been looked at
		if bytes.IndexByte(c[colon:], '@') >= 0 {
			return false
		}
		n := len(c) - colon - 1
		if n < 8 {
			return false
		}
		switch c[colon+1] {
		case '$', '{', '%', '[', '*', '(':
			return false
		}
		// a port: one to five digits and then anything but a letter or a digit (the next host of a list of hosts)
		d := colon + 1
		for d < len(c) && d-colon <= 6 && c[d] >= '0' && c[d] <= '9' {
			d++
		}
		if d > colon+1 && d-colon <= 6 && d < len(c) && dlpAlnum[c[d]] == 0 {
			return false
		}
		classes := uint8(0)
		for _, b := range c[colon+1:] {
			classes |= dlpClass[b]
		}
		return !(n < 16 && (classes == 1 || classes == 2 || classes == 4 || classes == 8))
	}
	return false
}

// dlpTarget: whether a response is looked at, decided once from its status and headers.
func dlpTarget(e *dlpEngine, status int, h http.Header) bool {
	if status < 200 || status == http.StatusNoContent || status == http.StatusPartialContent || status == http.StatusNotModified {
		return false
	}
	ct := strings.ToLower(h.Get("Content-Type"))
	if ct == "" || dlpUTF16Rx.MatchString(ct) {
		return false
	}
	match := false
	for _, p := range e.ct {
		if strings.HasPrefix(ct, p) {
			match = true
			break
		}
	}
	if !match {
		return false
	}
	// Compressed by the application (a compression middleware mounted after this one): not looked at, and counted.
	// Every line of the header counts: a response with any coding but identity is never modified.
	for _, line := range h.Values("Content-Encoding") {
		if ce := strings.ToLower(line); ce != "" && ce != "identity" {
			if e.sh != nil {
				e.sh.dlpN.skipEncoded.Add(1)
			}
			return false
		}
	}
	if h.Get("Content-Range") != "" || strings.HasPrefix(strings.ToLower(h.Get("Content-Disposition")), "attachment") {
		return false
	}
	return true
}

type dlpCounters struct {
	scanned, hits, swapped, untracked, masked, partial atomic.Int64
	skipBudget, skipBinary, skipSize, skipError        atomic.Int64
	skipEncoded                                        atomic.Int64
	winScanned, winHits, winSwapped, winBudget         atomic.Int64
	mu                                                 sync.Mutex
	byClass                                            map[string]int64
	seen                                               map[string]*dlpSeen
}

type dlpSeen struct {
	at time.Time
	n  int
}

func (s *Shield) dlpApply(v *DLPSection) {
	mode := v.Mode
	// The lower of the two; and an engine that only observes changes no response (values are counted, never replaced).
	if (s.dlpLocal == "detect" || s.Mode != "enforce") && mode == "swap" {
		mode = "detect"
	}
	if mode == "off" || s.dlpLocal == "off" {
		s.dlp.Store(nil)
		return
	}
	s.dlp.Store(s.dlpBuild(v, mode, s.dlpVault))
}

// dlpWanted: false when the response to this request is not looked at whatever it turns out to be: a HEAD request,
// an excluded path or a request with the test token. An excluded prefix exempts a settled path only (see exemptPath).
// (An Upgrade header of the request decides nothing, nor does the ending of its path: whoever sends the request could
// switch the check off with either. A connection that is upgraded is the application's, see Hijack; a static file is
// known by the type of the response, see dlpStatic.)
func (s *Shield) dlpWanted(e *dlpEngine, r *http.Request) bool {
	if r.Method == http.MethodHead {
		return false
	}
	pl := strings.ToLower(cut(r.URL.Path, maxPath))
	for _, p := range e.skip {
		if strings.HasPrefix(pl, p) {
			if exemptPath(r.URL.Path, pl) {
				return false
			}
			break
		}
	}
	if s.testDigest != nil && s.isTest(r) {
		return false
	}
	return true
}

// dlpStaticKind: the kind of static text file the ending of a path stands for ("js", "css", "svg"), "" for any other
// path. Other static files (images, fonts, media, archives) are no text and are not looked at anyway.
func dlpStaticKind(path string) string {
	if len(path) > 8 {
		path = path[len(path)-8:]
	}
	pl := strings.ToLower(path)
	switch {
	case strings.HasSuffix(pl, ".js"), strings.HasSuffix(pl, ".mjs"):
		return "js"
	case strings.HasSuffix(pl, ".css"):
		return "css"
	case strings.HasSuffix(pl, ".svg"):
		return "svg"
	}
	return ""
}

// dlpStatic: the response is the static file the path of its request names, by its Content-Type: a script, a style
// sheet or an SVG image. Such a response is not looked at. A path with one of these endings that is answered with
// another type (JSON, HTML) is looked at like any other.
func dlpStatic(kind string, h http.Header) bool {
	if kind == "" {
		return false
	}
	ct := strings.ToLower(h.Get("Content-Type"))
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = ct[:i]
	}
	ct = strings.TrimSpace(ct)
	switch kind {
	case "js":
		switch ct {
		case "text/javascript", "application/javascript", "application/x-javascript", "text/x-javascript",
			"text/ecmascript", "application/ecmascript", "application/x-ecmascript", "text/x-ecmascript":
			return true
		}
	case "css":
		return ct == "text/css"
	case "svg":
		return ct == "image/svg+xml"
	}
	return false
}

// dlpAfter does the bookkeeping after a piece was looked at. Never panics.
func (s *Shield) dlpAfter(st *dlpState, path string, status int) {
	defer func() { _ = recover() }()
	c := &s.dlpN
	if len(st.found) > 0 {
		s.dlpNote(st, strings.ToLower(cut(path, maxPath)), status)
	}
	if st.done && !st.counted {
		st.counted = true
		switch st.why {
		case "budget":
			c.skipBudget.Add(1)
			c.winBudget.Add(1)
		case "binary":
			c.skipBinary.Add(1)
		case "size":
			c.skipSize.Add(1)
		case "error":
			c.skipError.Add(1)
		}
	}
}

// dlpNote: what a response check found is counted, told to OnEvent and reported, at most once per rule and path
// shape in ten minutes. Neither the value nor the address the response went to is part of any of it.
func (s *Shield) dlpNote(st *dlpState, pl string, status int) {
	c := &s.dlpN
	shape := ShapePath(pl, false)
	if !dlpShapeRx.MatchString(shape) {
		shape = "/"
	}
	now := time.Now()
	found := st.found
	st.found = nil
	for _, h := range found {
		n64 := int64(h.n)
		c.hits.Add(n64)
		c.winHits.Add(n64)
		switch h.act {
		case "swap":
			c.swapped.Add(n64)
			c.winSwapped.Add(n64)
		case "untracked":
			c.untracked.Add(n64)
			c.winSwapped.Add(n64)
		case "mask":
			c.masked.Add(n64)
		}
		key := h.rule + "|" + h.act + "|" + shape
		c.mu.Lock()
		c.byClass[h.class] += n64
		e := c.seen[key]
		if e == nil {
			if len(c.seen) >= 256 {
				c.seen = map[string]*dlpSeen{}
			}
			e = &dlpSeen{}
			c.seen[key] = e
		}
		e.n += h.n
		if !e.at.IsZero() && now.Sub(e.at) < 10*time.Minute {
			c.mu.Unlock()
			continue
		}
		e.at = now
		count := e.n
		if count > 1000000 {
			count = 1000000
		}
		e.n = 0
		c.mu.Unlock()
		s.notify(Event{Type: "dlp_hit", Class: h.class, Rule: h.rule, Reason: h.act, N: count, Path: plainPath(cut(pl, 120)), Status: status})
		if !s.cloudEnabled || s.events == nil {
			continue
		}
		s.mu.Lock()
		s.evTokens += now.Sub(s.evRefill).Seconds()
		if s.evTokens > 20 {
			s.evTokens = 20
		}
		s.evRefill = now
		ok := s.evTokens >= 1+evReserve
		if ok {
			s.evTokens--
		}
		s.mu.Unlock()
		if !ok || !s.cloudReady() {
			s.cDropped.Add(1)
			continue
		}
		select {
		case s.events <- eventItem{kind: "dlp_hit", detail: map[string]any{"class": h.class, "rule": h.rule, "act": h.act, "n": count, "status": status, "path": shape}}:
		default:
			s.cDropped.Add(1)
		}
	}
}

// dlpWriter puts the response check between the application and the server for one response. Whether the response
// is looked at is decided from the headers that are sent (the server takes them when the status line goes out,
// whatever the application does with them afterwards). Everything here fails open: whatever goes wrong, the
// application's bytes are written as they are.
//
// The status line of a response that has a Content-Length waits for the first body bytes (the server would not have
// sent it earlier either), so that `Cache-Control: private, no-store` can be set when a value is replaced. While no
// byte and no status line has gone to the server (the first piece is waiting as a whole, or the status line is), the
// application may still change the headers, so the decision is taken again from them at every call that can send them
// (settle). A response whose status line is out (a flush, a status without a Content-Length) cannot get that header
// any more.
//
// The server reads the headers when the first call reaches it. That call is always one the application makes (Write,
// Flush, WriteHeader, or its return): the timer that lets waiting bytes go writes only to a response whose headers
// are out, and otherwise leaves the bytes to the application's next call (due).
type dlpWriter struct {
	http.ResponseWriter
	s       *Shield
	eng     *dlpEngine
	path    string
	static  string // the kind of static file the path names (see dlpStaticKind)
	ip      string
	mu      sync.Mutex
	status  int
	st      *dlpState
	decided bool
	wrote   bool // the status line went to the server (a call that sends the headers reached it)
	pending int  // a status code that waits for the first body bytes (0 = none)
	timer   *time.Timer
	flushed bool // the application asked for a flush while a candidate was waiting
	due     bool // the waiting bytes have waited their time; they go out with the application's next call
	closed  bool
}

func (w *dlpWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// target: whether the response is looked at, with the headers as they are now.
func (w *dlpWriter) target(code int) bool {
	h := w.Header()
	return dlpTarget(w.eng, code, h) && !dlpStatic(w.static, h)
}

func (w *dlpWriter) decide(code int) {
	w.decided = true
	defer func() {
		if recover() != nil {
			w.st = nil
		}
	}()
	if w.target(code) {
		w.st = w.eng.begin(w.ip, nil)
		w.s.dlpN.scanned.Add(1)
		w.s.dlpN.winScanned.Add(1)
	}
}

// sendHeader writes a waiting status line (mu held).
func (w *dlpWriter) sendHeader() {
	if w.pending != 0 {
		code := w.pending
		w.pending = 0
		w.wrote = true
		w.ResponseWriter.WriteHeader(code)
	}
}

// settle takes the decision again while nothing has gone to the server (mu held): the application may have changed
// the headers since (a Content-Encoding, another type). What is looked at is what is sent; a response that has become
// one the check does not look at is let go as it is, and the bytes that were waiting are returned to be written first.
func (w *dlpWriter) settle() (held []byte) {
	if w.wrote || w.st == nil {
		return nil
	}
	defer func() {
		if recover() != nil {
			w.st = nil
		}
	}()
	code := w.pending
	if code == 0 {
		code = w.status
	}
	if !w.target(code) {
		held = w.st.carry
		w.st = nil
		w.due = false
		w.s.dlpN.scanned.Add(-1)
		w.s.dlpN.winScanned.Add(-1)
	}
	return held
}

// changed: a value was replaced or masked and the headers are not out yet (mu held). The response is for this client
// only, and the headers that say what the bytes of the body are (ETag, Content-MD5, Digest, Content-Digest,
// Repr-Digest) no longer hold: they were computed from the body as it was.
func (w *dlpWriter) changed() {
	if w.wrote {
		return
	}
	h := w.Header()
	if !w.s.dlpKeepCaching {
		h.Set("Cache-Control", "private, no-store")
	}
	for k := range h {
		switch strings.ToLower(k) {
		case "etag", "content-md5", "digest", "content-digest", "repr-digest":
			delete(h, k)
		}
	}
}

func (w *dlpWriter) WriteHeader(code int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if code >= 100 && code < 200 && code != http.StatusSwitchingProtocols {
		w.ResponseWriter.WriteHeader(code) // informational: not the response yet
		return
	}
	if w.status == 0 {
		w.status = code
	}
	if !w.decided {
		w.decide(code)
		if w.st != nil && w.eng.swap && !w.s.dlpKeepCaching && w.Header().Get("Content-Length") != "" && !w.wrote && w.pending == 0 {
			w.pending = code
			return
		}
	} else if w.st != nil && !w.wrote {
		return // the response has begun (its first piece is waiting): the server would ignore the call as well
	}
	if w.pending != 0 {
		return // a second call: the server would ignore it as well
	}
	w.wrote = true
	w.ResponseWriter.WriteHeader(code)
}

func (w *dlpWriter) stopTimer() {
	if w.timer != nil {
		w.timer.Stop()
		w.timer = nil
	}
}

// onTime runs on the timer's goroutine. It writes only to a response whose headers are out: the first call that
// reaches the server makes it read the headers, which the application may be changing at this moment.
func (w *dlpWriter) onTime() {
	w.mu.Lock()
	defer w.mu.Unlock()
	defer func() { _ = recover() }()
	if w.closed || w.st == nil || w.st.done || w.timer == nil {
		return
	}
	w.timer = nil
	if !w.wrote {
		w.due = true
		return
	}
	w.letGo()
}

// letGo writes the bytes that have waited their time (mu held, the headers are out or go out with this call).
func (w *dlpWriter) letGo() {
	c := w.eng.release(w.st)
	// What was found when the waiting bytes were looked at as the end of the response is counted now.
	w.s.dlpAfter(w.st, w.path, w.status)
	if len(c) > 0 {
		w.s.dlpN.partial.Add(1)
		_, _ = w.ResponseWriter.Write(c)
		if w.flushed {
			w.flushed = false
			if f, ok := w.ResponseWriter.(http.Flusher); ok {
				f.Flush()
			}
		}
	}
}

func (w *dlpWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.decided {
		if w.status == 0 {
			w.status = http.StatusOK
		}
		w.decide(http.StatusOK)
	}
	held := w.settle()
	st := w.st
	if st == nil || st.done {
		w.sendHeader()
		w.wrote = true
		if len(held) > 0 {
			if _, err := w.ResponseWriter.Write(held); err != nil {
				return 0, err
			}
		}
		return w.ResponseWriter.Write(p)
	}
	w.stopTimer()
	w.due = false
	out := w.eng.feed(st, p, false)
	w.s.dlpAfter(st, w.path, w.status)
	if st.changed {
		w.changed()
	}
	if len(out) > 0 || len(p) == 0 {
		w.sendHeader()
		w.wrote = true
		if _, err := w.ResponseWriter.Write(out); err != nil {
			return 0, err
		}
	}
	if len(st.carry) > 0 {
		w.timer = time.AfterFunc(dlpHold, w.onTime)
	}
	return len(p), nil
}

func (w *dlpWriter) Flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if held := w.settle(); len(held) > 0 {
		w.sendHeader()
		w.wrote = true
		_, _ = w.ResponseWriter.Write(held)
	}
	f, canFlush := w.ResponseWriter.(http.Flusher)
	if canFlush && !w.decided {
		// Nothing was written yet: the status line goes out with this flush, with the headers as they are now. What is
		// looked at is decided from those, not from whatever the application sets after it.
		if w.status == 0 {
			w.status = http.StatusOK
		}
		w.decide(http.StatusOK)
	}
	if !canFlush {
		w.sendHeader()
		return
	}
	if st := w.st; st != nil && !st.done && len(st.carry) > 0 {
		if w.due {
			// The bytes have waited their time while the headers were not out: they go out with this flush.
			w.due = false
			func() {
				defer func() { _ = recover() }()
				c := w.eng.release(st)
				w.s.dlpAfter(st, w.path, w.status)
				if st.changed {
					w.changed()
				}
				w.sendHeader()
				w.wrote = true
				if len(c) > 0 {
					w.s.dlpN.partial.Add(1)
					_, _ = w.ResponseWriter.Write(c)
				}
			}()
		} else {
			w.flushed = true
		}
	}
	w.sendHeader()
	w.wrote = true
	f.Flush()
}

func (w *dlpWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	// The connection is the application's from here on: nothing is looked at, nothing is written by the check.
	w.stopTimer()
	w.st, w.decided, w.closed, w.pending = nil, true, true, 0
	if h, ok := w.ResponseWriter.(http.Hijacker); ok {
		return h.Hijack()
	}
	return nil, nil, http.ErrNotSupported
}

func (w *dlpWriter) Push(target string, opts *http.PushOptions) error {
	if p, ok := w.ResponseWriter.(http.Pusher); ok {
		return p.Push(target, opts)
	}
	return http.ErrNotSupported
}

// ReadFrom keeps the server's fast path for a file when the response is not looked at; a response that is looked at
// is copied through Write.
func (w *dlpWriter) ReadFrom(r io.Reader) (int64, error) {
	w.mu.Lock()
	if !w.decided {
		if w.status == 0 {
			w.status = http.StatusOK
		}
		w.decide(http.StatusOK)
	}
	held := w.settle()
	direct := w.st == nil || w.st.done
	if direct {
		w.sendHeader()
		w.wrote = true
		if len(held) > 0 {
			_, _ = w.ResponseWriter.Write(held)
		}
	}
	w.mu.Unlock()
	if direct {
		if rf, ok := w.ResponseWriter.(io.ReaderFrom); ok {
			return rf.ReadFrom(r)
		}
		return io.Copy(struct{ io.Writer }{w.ResponseWriter}, r)
	}
	return io.Copy(struct{ io.Writer }{w}, r)
}

// finish is called when the application has returned: what is still waiting is decided and written.
func (w *dlpWriter) finish() {
	w.mu.Lock()
	defer w.mu.Unlock()
	defer func() { _ = recover() }()
	w.stopTimer()
	if w.closed {
		return
	}
	w.closed = true
	if held := w.settle(); len(held) > 0 {
		w.sendHeader()
		w.wrote = true
		_, _ = w.ResponseWriter.Write(held)
	}
	st := w.st
	if st != nil && !st.done {
		out := w.eng.feed(st, nil, true)
		w.s.dlpAfter(st, w.path, w.status)
		if st.changed {
			w.changed()
		}
		w.sendHeader()
		if len(out) > 0 {
			w.wrote = true
			_, _ = w.ResponseWriter.Write(out)
		}
	}
	w.sendHeader()
}

// PolicyCaps is what an engine of this release announces with a rule update when nothing is switched off, without
// the usage report.
func PolicyCaps() string {
	caps := []string{policyCap}
	for _, h := range policySections {
		caps = append(caps, h.cap)
	}
	return strings.Join(caps, ";")
}

// PolicyReport is what a rules document says about plan and policy, and which parts of it pass the checks.
// State is "none" (no plan or policy in the document), "unsigned" (present but ignored), "absent" (plan only),
// "ok", or the reason the whole policy was refused: "bad_type", "too_large", "bad_rev" or "rev_rollback".
type PolicyReport struct {
	State    string
	Ent      *PolicyEnt
	Rev      int64 // -1 when no policy was accepted
	Sections map[string]any
	Rejected map[string]string
}

// InspectPolicy checks the plan and policy keys of a rules document (its JSON text) the way the engine does. Pure:
// nothing is applied. signed is whether the response signature was verified, now the time in Unix seconds, rev the
// policy revision already in use (-1 = none; a lower one is refused), enabled the section names to look at (nil =
// all known).
func InspectPolicy(doc []byte, signed bool, now, rev int64, enabled []string) PolicyReport {
	out := PolicyReport{State: "none", Rev: -1, Sections: map[string]any{}, Rejected: map[string]string{}}
	var keys struct {
		Ent    json.RawMessage `json:"ent"`
		Policy json.RawMessage `json:"policy"`
	}
	if json.Unmarshal(doc, &keys) != nil || (keys.Ent == nil && keys.Policy == nil) {
		return out
	}
	if !signed {
		out.State = "unsigned"
		return out
	}
	if keys.Ent != nil {
		var v any
		if json.Unmarshal(keys.Ent, &v) != nil {
			out.Rejected["ent"] = "bad_type"
		} else if ent, why := checkEnt(v); why != "" {
			out.Rejected["ent"] = why
		} else {
			out.Ent = ent
		}
	}
	if keys.Policy == nil {
		out.State = "absent"
		return out
	}
	var pv any
	if json.Unmarshal(keys.Policy, &pv) != nil {
		out.State = "bad_type"
		return out
	}
	policy, ok := pv.(map[string]any)
	if !ok {
		out.State = "bad_type"
		return out
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if enc.Encode(policy) != nil || buf.Len()-1 > policyMaxBytes {
		out.State = "too_large"
		return out
	}
	got, ok := policyInt(policy["rev"], 0, policyMaxInt)
	if !ok {
		out.State = "bad_rev"
		return out
	}
	if rev >= 0 && got < rev {
		out.State = "rev_rollback"
		return out
	}
	out.State, out.Rev = "ok", got
	for _, h := range policySections {
		sec, has := policy[h.name]
		if !has {
			continue
		}
		if enabled != nil {
			on := false
			for _, n := range enabled {
				on = on || n == h.name
			}
			if !on {
				continue
			}
		}
		value, why := func() (v any, why string) {
			defer func() {
				if recover() != nil {
					v, why = nil, "error"
				}
			}()
			if f := policyShapeFault(sec, h.text); f != "" {
				return nil, f
			}
			return h.validate(sec, now)
		}()
		if why != "" {
			out.Rejected[h.name] = cut(why, 32)
		} else {
			out.Sections[h.name] = value
		}
	}
	return out
}

// registeredDomain is the registered domain of a Host header ("" for an address, a single label or anything that is
// not a host name). An approximation without a suffix list: the last two labels, or three under a country-code
// second-level suffix.
func registeredDomain(host string) string {
	if host == "" || len(host) > 261 || host[0] == '[' {
		return ""
	}
	if i := strings.LastIndexByte(host, ':'); i >= 0 {
		host = host[:i]
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" || len(host) > 253 {
		return ""
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-') {
			return ""
		}
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return ""
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 {
			return ""
		}
	}
	tld, sld := labels[len(labels)-1], labels[len(labels)-2]
	if tld[0] < 'a' || tld[0] > 'z' {
		return ""
	}
	n := 2
	if len(labels) >= 3 && len(tld) == 2 && (publicSLD[sld] || publicSLDCC[sld+"."+tld]) {
		n = 3
	}
	return strings.Join(labels[len(labels)-n:], ".")
}

type policyState struct {
	mu          sync.Mutex
	on          bool
	enabled     []string
	rev         int64 // -1 = none
	seq         int64 // -1 = none
	okAt        time.Time
	confirmable bool
	ent         *PolicyEnt
	applied     []string
	rejected    map[string]string
	refresh     time.Duration
}

// usageWindow holds what one usage report counts: site names by registered domain (the names never leave the process).
type usageWindow struct {
	seen  sync.Map // Host header as received -> struct{}{}
	full  atomic.Bool
	mu    sync.Mutex
	seenN int
	hosts map[string]struct{}
}

type usageState struct {
	on     bool
	inst   string
	win    atomic.Pointer[usageWindow]
	mu     sync.Mutex
	from   int64
	base   int64
	nextAt time.Time
	sent   atomic.Int64
}

// policyInit reads the local switches. Options.Policy "off" ignores plan and policy altogether, Options.Fleet "off"
// ignores the addresses other servers of the workspace quarantined, Options.Usage "off" sends no request totals.
func (s *Shield) policyInit(o Options) {
	p := &s.pol
	p.on = s.cloudEnabled && !isOffWord(o.Policy)
	p.rev, p.seq, p.rejected, p.enabled, p.applied = -1, -1, map[string]string{}, nil, nil
	// Shared quarantine names an address only. Where local quarantine was narrowed to address + User-Agent, it stays off.
	s.fleetOn = p.on && !s.uaScope && !isOffWord(o.Fleet)
	// Response check: off unless switched on here. A policy can lower the setting, never raise it.
	s.dlpLocal = "off"
	if v := strings.ToLower(strings.TrimSpace(o.DLP)); v == "detect" || v == "swap" {
		s.dlpLocal = v
	}
	s.dlpOn = p.on && s.dlpLocal != "off"
	s.dlpLimitsLocal = map[string]int64{}
	for k, rng := range dlpLimits {
		n := rng[2]
		if v, ok := o.DLPLimits[k]; ok && int64(v) >= rng[0] {
			n = int64(v)
			if n > rng[1] {
				n = rng[1]
			}
		}
		s.dlpLimitsLocal[k] = n
	}
	s.dlpCTMay = append([]string{}, dlpCTMay...)
	for _, x := range o.DLPContentTypes {
		if dlpCTRx.MatchString(x) && len(s.dlpCTMay) < len(dlpCTMay)+16 {
			s.dlpCTMay = append(s.dlpCTMay, x)
		}
	}
	s.dlpAllow = nil
	for _, ap := range o.DLPAllowPaths {
		if strings.HasPrefix(ap, "/") && len(s.dlpAllow) < 64 {
			s.dlpAllow = append(s.dlpAllow, strings.ToLower(ap))
		}
	}
	s.dlpKeepCaching = o.DLPKeepCaching
	s.dlpVault = nil
	envNames, envAll := dlpEnvNames(o.DLPEnv)
	s.dlpEnvAll, s.dlpEnvSwap = envAll, o.DLPEnvSwap
	if s.dlpOn && len(envNames) > 0 {
		s.dlpVault = newDLPVault(os.Environ(), envNames, s.secret, strings.TrimSpace(o.Seed))
	}
	if s.dlpLocal != "off" && !s.dlpOn {
		s.logOnce("warn", "dlp_unpaired", "REDME_SHIELD_DLP / Options.DLP="+s.dlpLocal+" is set, but this engine is not paired (or REDME_SHIELD_POLICY is off). The response check works only with the policy of a paired workspace: responses are not looked at.")
	}
	if s.dlpOn && envAll {
		s.logOnce("warn", "dlp_env_names", `REDME_SHIELD_DLP_ENV / Options.DLPEnv must name the environment variables to look for (for example STRIPE_SECRET_KEY,DATABASE_PASSWORD). "All of them" is not taken, so no environment value is looked for.`)
	}
	if s.dlpVault != nil && s.dlpVault.refused > 0 {
		s.logOnce("warn", "dlp_env_public", fmt.Sprintf("%d of the variables named in REDME_SHIELD_DLP_ENV / Options.DLPEnv look public or are not secrets (a publishable or site key, an id, a name, an address) and are not looked for.", s.dlpVault.refused))
	}
	s.dlp.Store(nil)
	s.dlpN.mu.Lock()
	s.dlpN.byClass, s.dlpN.seen = map[string]int64{}, map[string]*dlpSeen{}
	s.dlpN.mu.Unlock()
	// Follow-up pages: off unless switched on here. Where quarantine is narrowed to address + User-Agent nobody
	// qualifies, so it stays off.
	s.mazeLocal = "off"
	if v := strings.ToLower(strings.TrimSpace(o.Maze)); v == "observe" || v == "on" {
		s.mazeLocal = v
	}
	s.mazeOn = p.on && s.mazeLocal != "off" && !s.uaScope
	s.mazeLimitsLocal = map[string]int64{}
	for k, rng := range mazeLimits {
		n := rng[2]
		if v, ok := o.MazeLimits[k]; ok && int64(v) >= rng[0] {
			n = int64(v)
			if n > rng[1] {
				n = rng[1]
			}
		}
		s.mazeLimitsLocal[k] = n
	}
	s.maze.Store(nil)
	s.mz.mu.Lock()
	s.mz.sess, s.mz.perIP, s.mz.told, s.mz.tokens = map[string]*mazeSess{}, map[string]*mazeWin{}, map[string]time.Duration{}, 10
	s.mz.mu.Unlock()
	if s.mzClock == nil {
		t0 := time.Now()
		s.mzClock = func() time.Duration { return time.Since(t0) }
		s.mzWall = func() int64 { return time.Now().Unix() }
		s.mzSleep = sleepCtx
		s.mzStack = "go"
	}
	// Reports that tie addresses together: which address a returned canary had been given to, and the call-back host
	// in an attack request.
	s.chainOn = p.on && !isOffWord(o.Chain)
	s.chain.Store(nil)
	caps := []string{}
	if p.on {
		caps = append(caps, policyCap)
		for _, h := range policySections {
			if h.enabled(s) {
				p.enabled = append(p.enabled, h.name)
				caps = append(caps, h.cap)
			}
		}
	}
	u := &s.use
	u.on = s.cloudEnabled && !isOffWord(o.Usage)
	u.win.Store(nil)
	s.tailoredOn = p.on && !isOffWord(o.Tailored)
	if u.on {
		caps = append(caps, usageCap)
	}
	if s.tailoredOn {
		caps = append(caps, tailoredCap)
	}
	if u.on {
		var nb [16]byte
		_, _ = rand.Read(nb[:])
		u.inst = hex.EncodeToString(nb[:])
		u.from = time.Now().Unix()
		u.base = s.cRequests.Load() - s.cSkipped.Load()
		u.nextAt = time.Now().Add(time.Duration((0.2 + mrand.Float64()*0.8) * float64(usageEvery)))
		u.win.Store(&usageWindow{hosts: map[string]struct{}{}})
	}
	s.caps = strings.Join(caps, ";")
}

func (s *Shield) policySectionByName(name string) *policySection {
	for _, h := range policySections {
		if h.name == name {
			return h
		}
	}
	return nil
}

// fleetApply puts in force the addresses quarantined by another server of the same workspace, each until its own
// end time. They are treated exactly like a local quarantine: the allow-list, known crawlers and IsProtected come first.
func (s *Shield) fleetApply(rows []FleetEntry) {
	now := time.Now()
	wall := now.Unix()
	next := make(map[netip.Addr]time.Time, len(rows))
	for _, r := range rows {
		if s.allowIPs.size() > 0 && s.allowIPs.has(r.Addr) {
			continue
		}
		next[r.Addr] = now.Add(time.Duration(r.Until-wall) * time.Second)
	}
	s.mu.Lock()
	s.fleet = next
	if _, ok := s.byRule["fleet"]; !ok {
		s.byRule["fleet"], s.wouldByRule["fleet"] = 0, 0
	}
	s.mu.Unlock()
}

func (s *Shield) fleetClear() {
	s.mu.Lock()
	if len(s.fleet) > 0 {
		s.fleet = nil
	}
	s.mu.Unlock()
}

// policyDrop forgets plan and policy: every optional feature a policy configured is off, the built-in rules go on.
func (s *Shield) policyDrop() {
	p := &s.pol
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, name := range p.enabled {
		s.policySectionByName(name).clear(s)
	}
	p.rev, p.seq, p.ent, p.applied, p.rejected, p.refresh, p.confirmable = -1, -1, nil, nil, map[string]string{}, 0, false
}

// policyNoteLocked records what failed a check and returns the sections that newly did (p.mu held). The caller
// reports them with policyTell after releasing the lock, so a callback may call Stats.
func (s *Shield) policyNoteLocked(rejected map[string]string) [][2]string {
	p := &s.pol
	var fresh [][2]string
	for name, reason := range rejected {
		if p.rejected[name] != reason {
			fresh = append(fresh, [2]string{name, reason})
		}
	}
	p.rejected = rejected
	sort.Slice(fresh, func(i, j int) bool { return fresh[i][0] < fresh[j][0] })
	return fresh
}

func (s *Shield) policyTell(fresh [][2]string, unsigned bool, over []string) {
	if unsigned {
		s.logOnce("info", "policy_unsigned", "The rule server sent plan or policy data in a response without a valid signature; it was ignored.")
	}
	if len(over) > 0 {
		s.logOnce("info", "plan_over", "The workspace is over a limit of its plan ("+strings.Join(over, ", ")+"). Protection is not affected.")
	}
	for _, f := range fresh {
		s.notify(Event{Type: "policy_rejected", Section: f[0], Reason: f[1]})
		s.logOnce("info", "policy_rejected", fmt.Sprintf("A policy section from the rule server did not pass the local checks and was not applied (%s: %s). The feature it configures stays off; everything else works as before.", f[0], f[1]))
	}
}

// policyAccept takes plan and policy from a rules document. Only a document whose response signature was verified
// can add, change or confirm them. An unsigned policy body may mean the server's policy changed, so it does not
// confirm the old one. A document without policy data, when unsigned lists are allowed, leaves it confirmable by 304.
func (s *Shield) policyAccept(doc []byte, signed bool) {
	p := &s.pol
	if !p.on {
		return
	}
	p.mu.Lock()
	r := InspectPolicy(doc, signed, time.Now().Unix(), p.rev, append([]string{}, p.enabled...))
	if r.State == "unsigned" || (r.State == "none" && !signed) {
		p.confirmable = r.State == "none" && !s.requireSigned
		p.mu.Unlock()
		s.policyTell(nil, r.State == "unsigned", nil)
		return
	}
	rejected := r.Rejected
	var over []string
	p.ent, p.refresh = r.Ent, 0
	if r.Ent != nil {
		p.refresh = time.Duration(r.Ent.RefreshS) * time.Second
		over = r.Ent.Over
	}
	if r.State == "rev_rollback" {
		// An older policy than the one in force: not applied, and it does not confirm the one in force either.
		rejected["policy"] = r.State
		p.confirmable = false
		fresh := s.policyNoteLocked(rejected)
		p.mu.Unlock()
		s.policyTell(fresh, false, over)
		return
	}
	if r.State == "ok" {
		p.rev = r.Rev
	} else if r.State != "none" && r.State != "absent" {
		rejected["policy"] = r.State
	}
	applied := []string{}
	for _, name := range p.enabled {
		h := s.policySectionByName(name)
		func() {
			defer func() {
				if recover() != nil {
					h.clear(s)
					rejected[name] = "error"
				}
			}()
			if v, ok := r.Sections[name]; ok {
				h.apply(s, v)
				applied = append(applied, name)
			} else {
				h.clear(s)
			}
		}()
	}
	p.applied, p.okAt, p.confirmable = applied, time.Now(), true
	noRules := s.dlpOn && rejected["dlp"] == ""
	for _, name := range applied {
		if name == "dlp" {
			noRules = false
		}
	}
	fresh := s.policyNoteLocked(rejected)
	p.mu.Unlock()
	if noRules {
		s.logOnce("info", "dlp_no_policy", "REDME_SHIELD_DLP / Options.DLP="+s.dlpLocal+" is set, but the policy of the workspace holds no response rules right now (its plan, or a setting in the console): responses are not looked at.")
	}
	s.policyTell(fresh, false, over)
}

// PolicyStats is the plan and policy received from the rule server: what is in force and what did not pass the
// local checks.
type PolicyStats struct {
	Enabled  bool              `json:"enabled"`
	Caps     string            `json:"caps"`
	Plan     string            `json:"plan"`
	Features []string          `json:"features"`
	Limits   map[string]int64  `json:"limits"`
	Over     []string          `json:"over"`
	RefreshS int               `json:"refresh_s"` // 0 = the built-in interval
	Rev      int64             `json:"rev"`       // -1 = no policy in force
	Sections []string          `json:"sections"`
	Rejected map[string]string `json:"rejected"`
}

func (s *Shield) policyStats() PolicyStats {
	p := &s.pol
	p.mu.Lock()
	defer p.mu.Unlock()
	st := PolicyStats{Enabled: p.on, Caps: s.caps, Rev: p.rev, Features: []string{}, Limits: map[string]int64{}, Over: []string{}, Sections: append([]string{}, p.applied...), Rejected: map[string]string{}, RefreshS: int(p.refresh / time.Second)}
	if p.rev < 0 {
		st.Rev = -1
	}
	if e := p.ent; e != nil {
		st.Plan, st.Features, st.Over = e.Plan, append(st.Features, e.Features...), append(st.Over, e.Over...)
		for k, v := range e.Limits {
			st.Limits[k] = v
		}
	}
	for k, v := range p.rejected {
		st.Rejected[k] = v
	}
	return st
}

func (s *Shield) usageHost(w *usageWindow, host string) {
	if len(host) > 261 {
		return
	}
	d := registeredDomain(host)
	w.mu.Lock()
	if w.seenN < 256 {
		w.seenN++
		w.seen.Store(host, struct{}{})
	}
	if d != "" && len(w.hosts) < usageMaxHosts {
		w.hosts[d] = struct{}{}
		if len(w.hosts) >= usageMaxHosts {
			w.full.Store(true)
		}
	}
	w.mu.Unlock()
}

// usageFlush sends one report per five minutes, only when there is something to say. Sent once: a report that fails
// is dropped, never retried or added to the next one, and a failure changes nothing else.
func (s *Shield) usageFlush() bool {
	u := &s.use
	if !u.on {
		return false
	}
	now := time.Now()
	total := s.cRequests.Load() - s.cSkipped.Load()
	old := u.win.Swap(&usageWindow{hosts: map[string]struct{}{}})
	hosts := 0
	if old != nil {
		old.mu.Lock()
		hosts = len(old.hosts)
		old.mu.Unlock()
	}
	u.mu.Lock()
	u.nextAt = now.Add(usageEvery)
	req := total - u.base
	if req < 0 {
		req = 0
	}
	// dlp_local: what the operator allows the response check to do here (off, detect or swap).
	doc := map[string]any{"inst": u.inst, "from": u.from, "to": now.Unix(), "req": req, "hosts": hosts, "dlp_local": s.dlpLocal}
	u.from, u.base = now.Unix(), total
	u.mu.Unlock()
	extra := false
	p := &s.pol
	p.mu.Lock()
	enabled := append([]string{}, p.enabled...)
	rejected := make([]map[string]string, 0, len(p.rejected))
	names := make([]string, 0, len(p.rejected))
	for k := range p.rejected {
		names = append(names, k)
	}
	sort.Strings(names)
	for i, k := range names {
		if i < 8 {
			rejected = append(rejected, map[string]string{"s": k, "r": p.rejected[k]})
		}
	}
	p.mu.Unlock()
	for _, name := range enabled {
		if h := s.policySectionByName(name); h.usage != nil {
			if part := h.usage(s); part != nil {
				doc[name] = part
				extra = true
			}
		}
	}
	doc["policy_rejected"] = rejected
	if !(req > 0 || extra || len(rejected) > 0) || !s.cloudReady() {
		return false
	}
	body, err := json.Marshal(doc)
	if err != nil {
		return false
	}
	_, code, _, err := s.signedCallX(http.MethodPost, "/v1/usage", body, "", false, false, false, true)
	if err != nil {
		// A rule server that does not know this call: ask again in six hours, not every five minutes.
		if code == http.StatusNotFound || code == http.StatusMethodNotAllowed || code == http.StatusNotImplemented {
			u.mu.Lock()
			u.nextAt = time.Now().Add(6 * time.Hour)
			u.mu.Unlock()
		}
		return false
	}
	u.sent.Add(1)
	return true
}

// ---- cloud link ------------------------------------------------------------------------------------------------------

func (s *Shield) cloudReady() bool {
	if !s.cloudEnabled {
		return false
	}
	c := &s.cloud
	c.mu.Lock()
	defer c.mu.Unlock()
	return !time.Now().Before(c.pausedUntil) && c.state != "degraded" && c.state != "auth_failed"
}

func (s *Shield) cloudOK() {
	c := &s.cloud
	c.mu.Lock()
	was := c.state
	c.fails, c.lastOK, c.state = 0, time.Now(), "ok"
	c.mu.Unlock()
	if was == "degraded" || was == "auth_failed" {
		s.unwarn("cloud_degraded", "cloud_auth", "cloud_recovered")
		s.logOnce("info", "cloud_recovered", "Cloud connection recovered; rule updates and telemetry resumed.")
		s.notify(Event{Type: "cloud_recovered"})
	}
}

func (s *Shield) cloudFail(kind, detail string, pause time.Duration) {
	c := &s.cloud
	c.mu.Lock()
	switch kind {
	case "rate_limited":
		// Being rate limited is not an outage: wait as told, keep every local rule, and do not count a failure.
		c.pausedUntil = time.Now().Add(pause)
		c.mu.Unlock()
		s.notify(Event{Type: "cloud_paused", Reason: pause.String()})
		return
	case "auth":
		first := c.state != "auth_failed"
		c.state = "auth_failed"
		c.fails++
		skew, known := c.skewS, c.skewKnown
		c.mu.Unlock()
		if first {
			hint := ""
			if known && (skew > 120 || skew < -120) {
				hint = fmt.Sprintf(" This host's clock differs from the server by %ds, which invalidates request signatures.", skew)
			}
			s.logOnce("warn", "cloud_auth", "Cloud rejected the signed request (HTTP "+detail+"). Local rules stay active; rule updates and telemetry are paused."+hint+" Check REDME_SHIELD_KEY_ID / REDME_SHIELD_SECRET with `npx redme-shield doctor`.")
			s.notify(Event{Type: "cloud_degraded", Reason: "auth"})
		}
		return
	}
	c.fails++
	turn := c.fails >= 3 && c.state != "degraded"
	if turn {
		c.state = "degraded"
	}
	c.mu.Unlock()
	if turn {
		s.unwarn("cloud_recovered")
		s.logOnce("warn", "cloud_degraded", "Cloud unreachable ("+detail+"). Local decoys, canaries, quarantine and the last received lists stay enforced; telemetry is paused and the connection is re-tested with backoff.")
		s.notify(Event{Type: "cloud_degraded", Reason: detail})
	}
}

var errCloudPaused = errors.New("cloud paused")

// signedCall returns (body, status, signed, err). It drives the cloud state machine for every outcome.
func (s *Shield) signedCall(method, path string, body []byte, etag string, probe bool) ([]byte, int, bool, error) {
	return s.signedCallOpt(method, path, body, etag, probe, true)
}

func (s *Shield) signedCallOpt(method, path string, body []byte, etag string, probe, markOK bool) ([]byte, int, bool, error) {
	return s.signedCallX(method, path, body, etag, probe, markOK, false, false)
}

// caps adds the capability header (rule updates only). aux marks a call whose outcome must not change the connection
// state: a failed usage report never pauses rule updates or events.
func (s *Shield) signedCallX(method, path string, body []byte, etag string, probe, markOK, caps, aux bool) ([]byte, int, bool, error) {
	if !probe {
		s.cloud.mu.Lock()
		paused := time.Now().Before(s.cloud.pausedUntil)
		s.cloud.mu.Unlock()
		if paused {
			return nil, 0, false, errCloudPaused
		}
	}
	ts := fmt.Sprintf("%d", time.Now().Unix())
	var nb [16]byte
	_, _ = rand.Read(nb[:])
	nonce := hex.EncodeToString(nb[:])
	bodySum := sha256.Sum256(body)
	msg := strings.Join([]string{ts, nonce, method, path, hex.EncodeToString(bodySum[:])}, "\n")
	mac := hmac.New(sha256.New, []byte(s.secret))
	mac.Write([]byte(msg))
	sig := hex.EncodeToString(mac.Sum(nil))

	var rdr io.Reader
	if method == http.MethodPost {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, s.Base+path, rdr)
	if err != nil {
		return nil, 0, false, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Shield-Key", s.KeyID)
	req.Header.Set("X-Shield-Ts", ts)
	req.Header.Set("X-Shield-Nonce", nonce)
	req.Header.Set("X-Shield-Sig", sig)
	req.Header.Set("User-Agent", "redmeshield-go/"+Version+" sdk/"+SDKVersion)
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	if caps && s.caps != "" {
		req.Header.Set("X-Shield-Caps", s.caps)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		if !aux {
			s.cloudFail("network", "network error", 0)
		}
		return nil, 0, false, err
	}
	defer resp.Body.Close()
	if aux {
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, resp.StatusCode, false, fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 65536))
		return nil, resp.StatusCode, false, nil
	}
	if d, perr := http.ParseTime(resp.Header.Get("Date")); perr == nil {
		s.cloud.mu.Lock()
		s.cloud.skewS, s.cloud.skewKnown = int64(time.Since(d).Seconds()), true
		s.cloud.mu.Unlock()
	}
	code := resp.StatusCode
	ra := resp.Header.Get("Retry-After")
	switch {
	case code == http.StatusTooManyRequests || (code == http.StatusServiceUnavailable && ra != ""):
		secs, perr := strconv.ParseFloat(ra, 64)
		if perr != nil || secs <= 0 {
			secs = 30
		}
		if secs < 1 {
			secs = 1
		}
		if secs > 300 {
			secs = 300
		}
		s.cloudFail("rate_limited", "", time.Duration(secs*float64(time.Second)))
		return nil, code, false, fmt.Errorf("HTTP %d", code)
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		s.cloudFail("auth", strconv.Itoa(code), 0)
		return nil, code, false, fmt.Errorf("HTTP %d", code)
	case code == http.StatusNotModified:
		// Not modified. It confirms the rules in use only when it answers a version this engine asked about and, where
		// rules documents are signed, carries a signature of its own (over the nonce, the status and an empty body).
		if etag == "" {
			s.cloudFail("http", "unexpected 304", 0)
			return nil, code, false, errors.New("unexpected 304")
		}
		confirmed := false
		if rsig := resp.Header.Get("X-Shield-Resp-Sig"); rsig != "" {
			empty := sha256.Sum256(nil)
			m := hmac.New(sha256.New, []byte(s.secret))
			m.Write([]byte(fmt.Sprintf("resp\n%s\n304\n%s", nonce, hex.EncodeToString(empty[:]))))
			if !hmac.Equal([]byte(rsig), []byte(hex.EncodeToString(m.Sum(nil)))) {
				s.cloudFail("http", "bad response signature", 0)
				return nil, code, false, errors.New("bad response signature")
			}
			confirmed = true
		}
		s.cloudOK()
		return nil, code, confirmed, nil
	case code >= 500:
		s.cloudFail("http", fmt.Sprintf("HTTP %d", code), 0)
		return nil, code, false, fmt.Errorf("HTTP %d", code)
	case code < 200 || code >= 300:
		return nil, code, false, fmt.Errorf("HTTP %d", code)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxRespBytes+1))
	if err != nil {
		s.cloudFail("network", "read error", 0)
		return nil, code, false, err
	}
	if len(raw) > maxRespBytes {
		return nil, code, false, errors.New("response too large")
	}
	// Optional response authentication (servers that send it): HMAC over our nonce + status + body hash.
	signed := false
	if rsig := resp.Header.Get("X-Shield-Resp-Sig"); rsig != "" {
		rh := sha256.Sum256(raw)
		m2 := hmac.New(sha256.New, []byte(s.secret))
		m2.Write([]byte(fmt.Sprintf("resp\n%s\n%d\n%s", nonce, code, hex.EncodeToString(rh[:]))))
		if !hmac.Equal([]byte(rsig), []byte(hex.EncodeToString(m2.Sum(nil)))) {
			s.cloudFail("http", "bad response signature", 0)
			return nil, code, false, errors.New("bad response signature")
		}
		signed = true
	}
	if markOK {
		s.cloudOK()
	}
	return raw, code, signed, nil
}

// autoEvent: automatic telemetry (decoy / canary hits) is coalesced per address and budgeted, so a probe flood can
// never turn this process into a request cannon or exhaust the workspace's cloud rate limit.
func (s *Shield) autoEvent(kind, ip, path, ua, rule string) {
	s.autoEventN(kind, ip, path, ua, rule, 0)
}

func (s *Shield) autoEventK(kind, ip, path, ua string, narrow int8, trap string) {
	s.autoEventX(kind, ip, path, ua, "", narrow, trap)
}

func (s *Shield) autoEventN(kind, ip, path, ua, rule string, narrow int8) {
	s.autoEventX(kind, ip, path, ua, rule, narrow, "")
}

func (s *Shield) autoEventX(kind, ip, path, ua, rule string, narrow int8, trap string) {
	s.autoEventFull(kind, ip, path, ua, rule, narrow, trap, nil)
}

func (s *Shield) autoEventE(kind, ip, path, ua string, narrow int8, trap string, extra map[string]any) {
	if len(extra) == 0 {
		extra = nil
	}
	s.autoEventFull(kind, ip, path, ua, "", narrow, trap, extra)
}

func (s *Shield) autoEventFull(kind, ip, path, ua, rule string, narrow int8, trap string, extra map[string]any) {
	if !s.cloudEnabled || s.events == nil {
		return
	}
	if a, err := netip.ParseAddr(ip); err == nil && isProtected(a.Unmap()) {
		return // nothing is reported about loopback, private and link-local clients
	}
	now := time.Now()
	key := kind + "|" + ip
	s.mu.Lock()
	if last, ok := s.evSeen[key]; ok && now.Sub(last) < 10*time.Second {
		s.mu.Unlock()
		return
	}
	if len(s.evSeen) >= 1024 {
		s.evSeen = make(map[string]time.Time)
	}
	s.evSeen[key] = now
	s.evTokens += now.Sub(s.evRefill).Seconds()
	if s.evTokens > 20 {
		s.evTokens = 20
	}
	s.evRefill = now
	// The last evReserve reports of the budget are kept for a returned canary, so that a flood of another kind cannot
	// use up what the report of a quarantine needs.
	need := 1.0 + evReserve
	if kind == "canary_trip" {
		need = 1
	}
	ok := s.evTokens >= need
	if ok {
		s.evTokens--
	}
	s.mu.Unlock()
	if !ok || !s.cloudReady() {
		s.cDropped.Add(1)
		return
	}
	select {
	case s.events <- eventItem{kind: kind, ip: ip, path: path, ua: ua, rule: rule, narrow: narrow, trap: trap, extra: extra}:
	default:
		s.cDropped.Add(1)
	}
}

func (s *Shield) enqueueEvent(kind, ip, path, ua string) {
	s.autoEvent(kind, ip, path, ua, "")
}

func (s *Shield) eventLoop() {
	for ev := range s.events {
		if !s.cloudReady() {
			s.cDropped.Add(1)
			continue
		}
		s.sendEvent(ev)
	}
}

func (s *Shield) sendEvent(ev eventItem) {
	a, _ := parseIP(ev.ip)
	ipStr := ""
	if a.IsValid() {
		ipStr = a.String()
	}
	detail := map[string]any{"path": ev.path, "ua": ev.ua}
	if ev.rule != "" {
		detail["rule"] = ev.rule
	}
	if ev.narrow != 0 {
		detail["narrow"] = ev.narrow == 2
	}
	if ev.trap != "" {
		detail["kind"] = ev.trap
	}
	if ev.detail != nil {
		detail = ev.detail
	}
	for k, v := range ev.extra {
		detail[k] = v
	}
	var ipVal any = ipStr
	if ev.detail != nil && ipStr == "" {
		ipVal = nil
	}
	payload, _ := json.Marshal(map[string]any{
		"kind":   ev.kind,
		"ip":     ipVal,
		"detail": detail,
		"sdk":    "go/" + Version,
	})
	_, _, _, _ = s.signedCall(http.MethodPost, "/v1/events", payload, "", false)
}

func (s *Shield) expireListsIfStale() {
	if s.listsMaxStale <= 0 {
		return
	}
	c := &s.cloud
	c.mu.Lock()
	stale := !c.listsOK.IsZero() && !c.expired && time.Since(c.listsOK) > s.listsMaxStale
	if stale {
		c.expired = true
	}
	c.mu.Unlock()
	if stale {
		// Never keep blocking on rules nobody could confirm or retract for this long: fall back to built-in rules.
		s.mu.Lock()
		s.lists = compile(listsDoc{}, false)
		s.etag = ""
		s.mu.Unlock()
		s.logOnce("warn", "lists_expired", fmt.Sprintf("No rule update for %.0fh: lists received from the cloud were dropped (built-in decoys, canaries and local quarantine remain active).", s.listsMaxStale.Hours()))
		s.notify(Event{Type: "lists_expired"})
		s.policyDrop()
	}
	// A policy nobody confirmed for that long goes the same way, also while rule updates still arrive.
	p := &s.pol
	p.mu.Lock()
	old := (p.rev >= 0 || p.ent != nil) && time.Since(p.okAt) > s.listsMaxStale
	p.mu.Unlock()
	if old {
		s.policyDrop()
		s.mu.Lock()
		s.etag = ""
		s.mu.Unlock()
	}
}

// staleSeq reports whether a rules document is older than the one in use; such a document is refused as a whole.
// `seq` rises with every document the rule server builds. The mark is taken from signed documents only and is
// forgotten with the lists.
func (s *Shield) staleSeq(v any, signed bool) bool {
	seq, ok := policyInt(v, 0, policyMaxInt)
	if !ok {
		return false
	}
	p := &s.pol
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.seq >= 0 && seq < p.seq {
		return true
	}
	if signed {
		p.seq = seq
	}
	return false
}

// RefreshNow fetches the paired lists once. It reports whether the cloud answered (200 or 304).
func (s *Shield) RefreshNow() bool {
	if !s.cloudEnabled {
		return false
	}
	s.mu.RLock()
	etag := s.etag
	s.mu.RUnlock()
	c := &s.cloud
	c.mu.Lock()
	probe := !time.Now().Before(c.pausedUntil)
	c.mu.Unlock()
	ok := false
	unconfirmed := false
	raw, code, signed, err := s.signedCallX(http.MethodGet, "/v1/lists", nil, etag, probe, false, true, false)
	if err == nil && code == http.StatusNotModified {
		ok = true
		// Where rules documents are signed, an unsigned "not modified" confirms nothing: the rules in use keep their
		// age, and after a while without a signed answer the whole document is asked for again.
		c.mu.Lock()
		if s.requireSigned && !signed {
			if time.Since(c.signedAt) > c.recheck {
				s.mu.Lock()
				s.etag = ""
				s.mu.Unlock()
				c.recheck = newRecheck()
			}
			unconfirmed = true
		} else if signed {
			c.signedAt = time.Now()
		}
		c.mu.Unlock()
		if !unconfirmed {
			s.pol.mu.Lock()
			if signed || s.pol.confirmable {
				s.pol.okAt = time.Now() // not modified: the policy in force is still the server's
			}
			s.pol.mu.Unlock()
		}
	} else if err == nil && code == http.StatusOK && len(raw) > 0 {
		var d listsDoc
		if s.requireSigned && !signed {
			s.logOnce("warn", "unsigned_lists", "The rule server answered without a valid signature; the update was not applied and the rules in use stay in force. Rules documents must be signed unless REDME_SHIELD_REQUIRE_SIGNED_LISTS=0 (AllowUnsignedLists) is set.")
		} else if json.Unmarshal(raw, &d) != nil {
			s.cloudFail("http", "invalid JSON in response", 0)
		} else if s.staleSeq(d.Seq, signed) {
			s.cloudOK()
			s.logOnce("info", "stale_lists", "The rule server answered with a rules document older than the one in use; it was not applied.")
		} else {
			s.cloudOK()
			// Tailored paths are taken from a signed document only, whatever RequireSignedLists says.
			cl := compile(d, s.tailoredOn && signed)
			if signed {
				c.mu.Lock()
				c.signedAt = time.Now()
				c.mu.Unlock()
			}
			s.mu.Lock()
			s.lists = cl
			// The version comes back in a request header: anything that is not a short printable token is not kept.
			s.etag = ""
			if etagRx.MatchString(d.Version) {
				s.etag = d.Version
			}
			s.mu.Unlock()
			s.policyAccept(raw, signed)
			if cl.rejected > 0 {
				s.logOnce("info", "rules_rejected", fmt.Sprintf("%d rule(s) from the cloud were not applied locally: %d address range(s) broader than /20 (IPv4) or /48 (IPv6) or covering private addresses, %d path or User-Agent rule(s) broad enough to match ordinary traffic. This is the engine's own safety limit; nothing needs to be done.", cl.rejected, cl.rejectedRanges, cl.rejected-cl.rejectedRanges))
			}
			ok = true
		}
	}
	c.mu.Lock()
	if ok && !unconfirmed {
		c.listsOK = time.Now()
		c.signed = signed || (code == http.StatusNotModified && c.signed)
		if c.expired {
			c.expired = false
		}
	}
	// Healthy: steady cadence. Failing: exponential backoff (capped at 5 min) with jitter; the next attempt is the probe.
	backoff := 30 * time.Second
	s.pol.mu.Lock()
	if s.pol.refresh > 0 {
		backoff = s.pol.refresh
	}
	s.pol.mu.Unlock()
	if c.fails > 0 {
		exp := c.fails
		if exp > 6 {
			exp = 6
		}
		backoff = 30 * time.Second * time.Duration(1<<uint(exp))
		if backoff > 5*time.Minute {
			backoff = 5 * time.Minute
		}
		backoff = time.Duration(float64(backoff) * (0.75 + mrand.Float64()*0.5))
	}
	c.nextRefresh = time.Now().Add(backoff)
	c.mu.Unlock()
	if ok && !unconfirmed {
		s.unwarn("lists_expired")
	}
	return ok
}

func (s *Shield) refreshLoop() {
	for {
		s.expireListsIfStale()
		s.flushWatch()
		c := &s.cloud
		c.mu.Lock()
		now := time.Now()
		due := !now.Before(c.nextRefresh) && !now.Before(c.pausedUntil)
		c.mu.Unlock()
		if s.use.on {
			s.use.mu.Lock()
			report := !now.Before(s.use.nextAt)
			s.use.mu.Unlock()
			if report {
				s.usageFlush()
			}
		}
		if due {
			s.RefreshNow()
			c.mu.Lock()
			healthy := c.state == "ok"
			c.mu.Unlock()
			last := s.sbomSentAt.Load()
			if healthy && s.sbomEnabled && (last == 0 || time.Now().Unix()-last >= 43200) {
				if s.ReportSBOMNow() != nil {
					s.sbomSentAt.Store(time.Now().Unix() - 43200 + 600) // retry in 10 minutes, not on every refresh
				}
			}
		}
		time.Sleep(10 * time.Second)
	}
}

// inventoryRow turns one module of the build into a row of the dependency inventory, or nil when it has no usable
// version (the main module in a development build, an empty entry). A replaced module is reported as its
// replacement when that names a version.
func inventoryRow(dep *debug.Module) map[string]string {
	if dep == nil {
		return nil
	}
	used := dep
	if r := dep.Replace; r != nil && r.Version != "" {
		used = r
	}
	version := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(used.Version), "v"), "+incompatible")
	if used.Path == "" || version == "" || version == "(devel)" {
		return nil
	}
	return map[string]string{"ecosystem": "Go", "name": used.Path, "version": version}
}

// CollectRuntimeSBOM reports what the binary was built from: module paths and versions recorded by the Go
// toolchain (at most 600), the Go version, and whether the process runs as root. It reads nothing from disk.
func CollectRuntimeSBOM() map[string]any {
	rows := make([]map[string]string, 0, 32)
	if build, have := debug.ReadBuildInfo(); have && build != nil {
		for _, dep := range build.Deps {
			if len(rows) >= 600 {
				break
			}
			if row := inventoryRow(dep); row != nil {
				rows = append(rows, row)
			}
		}
	}
	euid := os.Geteuid()
	return map[string]any{
		"running_as_root": euid == 0,
		"runtime_info":    map[string]any{"sdk": "go/" + Version, "runtime": runtime.Version(), "uid": euid},
		"packages":        rows,
	}
}

// CollectRuntimeSBOM is the same inventory as the package-level function.
func (sh *Shield) CollectRuntimeSBOM() map[string]any {
	return CollectRuntimeSBOM()
}

func (s *Shield) ReportSBOMNow() error {
	if !s.cloudEnabled || !s.sbomEnabled {
		return nil
	}
	body, err := json.Marshal(CollectRuntimeSBOM())
	if err != nil {
		return err
	}
	_, code, _, err := s.signedCall(http.MethodPost, "/v1/sbom", body, "", false)
	if err != nil {
		return err
	}
	if code >= 200 && code < 300 {
		s.sbomSentAt.Store(time.Now().Unix())
		return nil
	}
	return fmt.Errorf("sbom HTTP %d", code)
}
