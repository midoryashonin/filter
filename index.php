<?php
declare(strict_types=1);

/*
|--------------------------------------------------------------------------
| MASTER POPUNDER TRAFFIC FILTER
| PopAds -> Filter -> Monetag
|--------------------------------------------------------------------------
| Bad traffic redirects to Google.
| Good traffic redirects to your Monetag link.
|--------------------------------------------------------------------------
*/

session_start();

/* =========================
   CONFIG
========================= */

$MONETAG_URL = "https://YOUR_MONETAG_LINK_HERE";
$BAD_REDIRECT_URL = "https://www.google.com";

$ENABLE_LOGGING = true;
$DB_FILE = __DIR__ . "/traffic_logs.sqlite";

$MIN_PASS_SCORE = 60;
$MAX_BAD_SCORE = 100;

$ENABLE_JS_CHALLENGE = true;
$JS_COOKIE_NAME = "human_check_v1";

$RATE_LIMIT_SECONDS = 8;
$MAX_VISITS_PER_HOUR = 20;

/*
Optional free/cheap proxy API.
Leave empty if you do not use it.

Examples:
IPHub: https://iphub.info
IPQualityScore: https://www.ipqualityscore.com
*/
$IPHUB_API_KEY = ""; 
$USE_IPHUB = false;


/* =========================
   HELPERS
========================= */

function get_ip(): string {
    $headers = [
        'HTTP_CF_CONNECTING_IP',
        'HTTP_X_FORWARDED_FOR',
        'HTTP_X_REAL_IP',
        'REMOTE_ADDR'
    ];

    foreach ($headers as $header) {
        if (!empty($_SERVER[$header])) {
            $ip = explode(',', $_SERVER[$header])[0];
            return trim($ip);
        }
    }

    return "0.0.0.0";
}

function redirect_bad(string $url): void {
    header("Location: " . $url, true, 302);
    exit;
}

function redirect_good(string $url): void {
    header("Location: " . $url, true, 302);
    exit;
}

function contains_any(string $haystack, array $needles): bool {
    foreach ($needles as $needle) {
        if (stripos($haystack, $needle) !== false) {
            return true;
        }
    }
    return false;
}

function init_db(string $dbFile): PDO {
    $pdo = new PDO("sqlite:" . $dbFile);
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);

    $pdo->exec("
        CREATE TABLE IF NOT EXISTS visits (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT,
            user_agent TEXT,
            referer TEXT,
            country TEXT,
            score INTEGER,
            decision TEXT,
            reason TEXT,
            created_at INTEGER
        )
    ");

    return $pdo;
}

function log_visit(PDO $pdo, string $ip, string $ua, string $ref, int $score, string $decision, string $reason): void {
    $stmt = $pdo->prepare("
        INSERT INTO visits 
        (ip, user_agent, referer, country, score, decision, reason, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ");

    $country = $_SERVER['HTTP_CF_IPCOUNTRY'] ?? '';

    $stmt->execute([
        $ip,
        $ua,
        $ref,
        $country,
        $score,
        $decision,
        $reason,
        time()
    ]);
}

function count_recent_visits(PDO $pdo, string $ip, int $seconds): int {
    $since = time() - $seconds;
    $stmt = $pdo->prepare("SELECT COUNT(*) FROM visits WHERE ip = ? AND created_at >= ?");
    $stmt->execute([$ip, $since]);
    return (int)$stmt->fetchColumn();
}

function iphub_check(string $ip, string $apiKey): int {
    if (empty($apiKey)) return 0;

    $ch = curl_init();
    curl_setopt_array($ch, [
        CURLOPT_URL => "http://v2.api.iphub.info/ip/" . urlencode($ip),
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT => 3,
        CURLOPT_HTTPHEADER => [
            "X-Key: " . $apiKey
        ]
    ]);

    $response = curl_exec($ch);
    curl_close($ch);

    if (!$response) return 0;

    $data = json_decode($response, true);

    if (!is_array($data)) return 0;

    /*
      block = 0 residential
      block = 1 non-residential / hosting / proxy
      block = 2 mixed
    */
    if (isset($data['block'])) {
        if ((int)$data['block'] === 1) return 45;
        if ((int)$data['block'] === 2) return 25;
    }

    return 0;
}


/* =========================
   COLLECT DATA
========================= */

$ip = get_ip();
$ua = $_SERVER['HTTP_USER_AGENT'] ?? '';
$ref = $_SERVER['HTTP_REFERER'] ?? '';
$accept = $_SERVER['HTTP_ACCEPT'] ?? '';
$lang = $_SERVER['HTTP_ACCEPT_LANGUAGE'] ?? '';
$encoding = $_SERVER['HTTP_ACCEPT_ENCODING'] ?? '';

$score = 100;
$reasons = [];

$pdo = null;

if ($ENABLE_LOGGING) {
    $pdo = init_db($DB_FILE);
}


/* =========================
   BASIC IP CHECKS
========================= */

if ($ip === "0.0.0.0" || !filter_var($ip, FILTER_VALIDATE_IP)) {
    $score -= 60;
    $reasons[] = "invalid_ip";
}

if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
    $score -= 40;
    $reasons[] = "private_or_reserved_ip";
}


/* =========================
   USER AGENT BOT CHECK
========================= */

$badUaKeywords = [
    'bot', 'crawler', 'spider', 'scraper', 'curl', 'wget',
    'python', 'requests', 'httpclient', 'java', 'go-http-client',
    'node', 'axios', 'headless', 'phantomjs', 'selenium',
    'puppeteer', 'playwright', 'chrome-lighthouse',
    'facebookexternalhit', 'preview', 'monitor', 'uptime',
    'masscan', 'nmap', 'zgrab'
];

if (empty($ua)) {
    $score -= 60;
    $reasons[] = "empty_user_agent";
}

if (contains_any($ua, $badUaKeywords)) {
    $score -= 55;
    $reasons[] = "bot_user_agent";
}

if (strlen($ua) < 20) {
    $score -= 25;
    $reasons[] = "short_user_agent";
}

if (strlen($ua) > 400) {
    $score -= 20;
    $reasons[] = "too_long_user_agent";
}


/* =========================
   HEADER SANITY CHECKS
========================= */

if (empty($accept)) {
    $score -= 20;
    $reasons[] = "missing_accept_header";
}

if (empty($lang)) {
    $score -= 15;
    $reasons[] = "missing_language";
}

if (empty($encoding)) {
    $score -= 10;
    $reasons[] = "missing_encoding";
}


/* =========================
   BROWSER/DEVICE CHECKS
========================= */

$isMobile = preg_match('/android|iphone|ipad|ipod|mobile/i', $ua) === 1;
$isWindows = preg_match('/windows/i', $ua) === 1;
$isMac = preg_match('/macintosh|mac os/i', $ua) === 1;
$isLinux = preg_match('/linux/i', $ua) === 1;

$hasBrowser = preg_match('/chrome|safari|firefox|edg|opera|samsungbrowser/i', $ua) === 1;

if (!$hasBrowser) {
    $score -= 30;
    $reasons[] = "no_real_browser_detected";
}

if ($isMobile && $isWindows) {
    $score -= 35;
    $reasons[] = "impossible_mobile_windows_combo";
}

if (!$isMobile && !$isWindows && !$isMac && !$isLinux) {
    $score -= 20;
    $reasons[] = "unknown_platform";
}


/* =========================
   REFERRER CHECK
========================= */

if (!empty($ref)) {
    $badRefKeywords = [
        'localhost',
        '127.0.0.1',
        'bot',
        'scanner',
        'trafficbot',
        'autosurf'
    ];

    if (contains_any($ref, $badRefKeywords)) {
        $score -= 35;
        $reasons[] = "bad_referrer";
    }
}


/* =========================
   RATE LIMIT CHECK
========================= */

if ($ENABLE_LOGGING && $pdo) {
    $recentShort = count_recent_visits($pdo, $ip, $RATE_LIMIT_SECONDS);
    $recentHour = count_recent_visits($pdo, $ip, 3600);

    if ($recentShort >= 2) {
        $score -= 40;
        $reasons[] = "too_fast_repeat_visit";
    }

    if ($recentHour > $MAX_VISITS_PER_HOUR) {
        $score -= 60;
        $reasons[] = "too_many_visits_per_hour";
    }
}


/* =========================
   OPTIONAL IPHUB PROXY CHECK
========================= */

if ($USE_IPHUB && !empty($IPHUB_API_KEY)) {
    $penalty = iphub_check($ip, $IPHUB_API_KEY);

    if ($penalty > 0) {
        $score -= $penalty;
        $reasons[] = "proxy_vpn_datacenter_api";
    }
}


/* =========================
   JS HUMAN CHALLENGE
========================= */

if ($ENABLE_JS_CHALLENGE) {
    if (empty($_COOKIE[$JS_COOKIE_NAME])) {
        ?>
        <!DOCTYPE html>
        <html>
        <head>
            <meta charset="UTF-8">
            <title>Checking...</title>
            <meta name="robots" content="noindex,nofollow">
            <style>
                body {
                    font-family: Arial, sans-serif;
                    background: #fff;
                    color: #222;
                    text-align: center;
                    padding-top: 80px;
                }
            </style>
        </head>
        <body>
            <p>Checking your browser...</p>

            <script>
                (function () {
                    let score = 0;

                    if (navigator.webdriver) score -= 50;
                    if (!navigator.cookieEnabled) score -= 20;
                    if (!navigator.language) score -= 10;
                    if (!screen.width || !screen.height) score -= 20;
                    if (screen.width < 200 || screen.height < 200) score -= 30;
                    if (!window.chrome && navigator.userAgent.includes("Chrome")) score -= 10;

                    let data = [
                        navigator.userAgent,
                        navigator.language,
                        screen.width + "x" + screen.height,
                        new Date().getTimezoneOffset(),
                        navigator.hardwareConcurrency || 0,
                        navigator.deviceMemory || 0,
                        score
                    ].join("|");

                    document.cookie = "<?php echo $JS_COOKIE_NAME; ?>=" + encodeURIComponent(btoa(data)) + "; path=/; max-age=3600; SameSite=Lax";

                    setTimeout(function () {
                        window.location.reload();
                    }, 700);
                })();
            </script>
        </body>
        </html>
        <?php
        exit;
    } else {
        $decoded = base64_decode(urldecode($_COOKIE[$JS_COOKIE_NAME]), true);

        if (!$decoded) {
            $score -= 30;
            $reasons[] = "bad_js_cookie";
        } else {
            if (stripos($decoded, "webdriver") !== false) {
                $score -= 40;
                $reasons[] = "webdriver_detected";
            }

            if (strlen($decoded) < 20) {
                $score -= 20;
                $reasons[] = "weak_js_fingerprint";
            }
        }
    }
}


/* =========================
   FINAL DECISION
========================= */

if ($score < 0) {
    $score = 0;
}

$reasonText = implode(",", $reasons);

if ($score >= $MIN_PASS_SCORE) {
    if ($ENABLE_LOGGING && $pdo) {
        log_visit($pdo, $ip, $ua, $ref, $score, "GOOD", $reasonText);
    }

    redirect_good($MONETAG_URL);
} else {
    if ($ENABLE_LOGGING && $pdo) {
        log_visit($pdo, $ip, $ua, $ref, $score, "BAD", $reasonText);
    }

    redirect_bad($BAD_REDIRECT_URL);
}
