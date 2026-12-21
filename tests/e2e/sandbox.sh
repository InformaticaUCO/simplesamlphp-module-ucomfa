#!/bin/bash
# End-to-end test against the SimpleSAMLphp sandbox + MariaDB: vendor/bin/sandbox up first.
set -euo pipefail

base="${SANDBOX_URL:-http://localhost:8080}/simplesaml"
jar_portal=$(mktemp)
jar_login=$(mktemp)
jar_admin=$(mktemp)
jar_post_reset=$(mktemp)
trap 'rm -f "$jar_portal" "$jar_login" "$jar_admin" "$jar_post_reset"' EXIT

fail() { echo "e2e: $1" >&2; exit 1; }

saml_login_and_follow() {
    local jar="$1"
    local start_url="$2"
    local user="$3"
    local pass="$4"

    # Follow redirects to the IdP login form
    local form_url
    form_url=$(curl -fsS -L -b "$jar" -c "$jar" -o /dev/null -w '%{url_effective}' "$start_url")

    # Extract AuthState if present, then post credentials
    local idp_resp
    idp_resp=$(curl -fsS -L -b "$jar" -c "$jar" "$form_url" \
        --data-urlencode "username=$user" \
        --data-urlencode "password=$pass")

    # If the IdP returned a SAML HTTP-POST auto-submit form, extract action + inputs and POST to ACS
    if grep -q 'name="SAMLResponse"' <<< "$idp_resp"; then
        local acs_url saml_response relay_state
        read -r acs_url saml_response relay_state < <(php -r '
            $html = stream_get_contents(STDIN);
            libxml_use_internal_errors(true);
            $dom = new DOMDocument();
            $dom->loadHTML($html);
            $form = $dom->getElementsByTagName("form")->item(0);
            $action = $form ? $form->getAttribute("action") : "";
            $saml = "";
            $relay = "";
            foreach ($dom->getElementsByTagName("input") as $inp) {
                if ($inp->getAttribute("name") === "SAMLResponse") $saml = $inp->getAttribute("value");
                if ($inp->getAttribute("name") === "RelayState") $relay = $inp->getAttribute("value");
            }
            echo $action . " " . $saml . " " . $relay;
        ' <<< "$idp_resp")
        curl -fsS -L -b "$jar" -c "$jar" "$acs_url" \
            --data-urlencode "SAMLResponse=$saml_response" \
            --data-urlencode "RelayState=$relay_state"
    else
        printf '%s' "$idp_resp"
    fi
}

echo "e2e: 1. Logging in as student to MFA portal and enrolling TOTP..."
portal_page=$(saml_login_and_follow "$jar_portal" "$base/module.php/ucomfa/" "student" "studentpass")
grep -q 'My MFA Settings' <<< "$portal_page" || fail "portal page did not load for student"

setup_page=$(curl -fsS -L -b "$jar_portal" -c "$jar_portal" "$base/module.php/ucomfa/totp/setup")
totp_csrf=$(sed -n 's/.*name="csrf_token" value="\([^"]*\)".*/\1/p' <<< "$setup_page" | head -1)
totp_secret=$(sed -n 's/.*<code[^>]*>\([A-Z2-7]\{16,\}\)<\/code>.*/\1/p' <<< "$setup_page" | head -1)
[[ -n "$totp_csrf" && -n "$totp_secret" ]] || fail "could not extract TOTP setup secret or CSRF token"

totp_code=$(php -r '
    require "vendor/autoload.php";
    echo OTPHP\TOTP::createFromSecret($argv[1], new OTPHP\InternalClock())->now();
' "$totp_secret")

codes_page=$(curl -fsS -L -b "$jar_portal" -c "$jar_portal" "$base/module.php/ucomfa/totp/setup" \
    --data-urlencode "csrf_token=$totp_csrf" \
    --data-urlencode "code=$totp_code")
grep -q 'MFA activated!' <<< "$codes_page" || fail "recovery codes page not shown after first TOTP enrollment"

echo "e2e: 2. Fresh login as student must trigger MFA challenge..."
login_form_url=$(curl -fsS -L -b "$jar_login" -c "$jar_login" -o /dev/null -w '%{url_effective}' \
    "$base/module.php/saml/sp/login/default-sp?ReturnTo=$base/module.php/core/welcome")
verify_resp=$(curl -fsS -L -b "$jar_login" -c "$jar_login" "$login_form_url" \
    --data-urlencode "username=student" \
    --data-urlencode "password=studentpass")

grep -q 'Two-factor authentication' <<< "$verify_resp" || fail "MfaFilter did not challenge student on login"

verify_csrf=$(sed -n 's/.*name="csrf_token" value="\([^"]*\)".*/\1/p' <<< "$verify_resp" | head -1)
verify_state=$(sed -n 's/.*name="StateId" value="\([^"]*\)".*/\1/p' <<< "$verify_resp" | head -1)
[[ -n "$verify_csrf" && -n "$verify_state" ]] || fail "missing CSRF or StateId on /verify"

# Compute next timestep code so anti-replay accepts it even inside the same 30s window as enrollment
totp_code2=$(php -r '
    require "vendor/autoload.php";
    echo OTPHP\TOTP::createFromSecret($argv[1], new OTPHP\InternalClock())->at(time() + 30);
' "$totp_secret")

after_mfa=$(curl -fsS -L -b "$jar_login" -c "$jar_login" "$base/module.php/ucomfa/verify" \
    --data-urlencode "csrf_token=$verify_csrf" \
    --data-urlencode "StateId=$verify_state" \
    --data-urlencode "method=totp" \
    --data-urlencode "code=$totp_code2")

grep -q 'name="SAMLResponse"' <<< "$after_mfa" || fail "SAMLResponse not returned after valid TOTP verification"

echo "e2e: 3. Admin panel search, reset with reason, and audit verification..."
admin_form=$(curl -fsS -L -b "$jar_admin" -c "$jar_admin" -o /dev/null -w '%{url_effective}' \
    "$base/module.php/ucomfa/admin?uid=student")
admin_page=$(curl -fsS -L -b "$jar_admin" -c "$jar_admin" "$admin_form" \
    --data-urlencode "username=admin" \
    --data-urlencode "password=admin")
grep -q 'MFA status for student' <<< "$admin_page" || fail "admin page did not show student MFA status"

admin_csrf=$(sed -n 's/.*name="csrf_token" value="\([^"]*\)".*/\1/p' <<< "$admin_page" | head -1)
[[ -n "$admin_csrf" ]] || fail "missing CSRF token on admin page"

reset_page=$(curl -fsS -L -b "$jar_admin" -c "$jar_admin" "$base/module.php/ucomfa/admin/reset" \
    --data-urlencode "csrf_token=$admin_csrf" \
    --data-urlencode "uid=student" \
    --data-urlencode "scope=all" \
    --data-urlencode "reason=E2E presencial check")
grep -q 'admin_reset_all' <<< "$reset_page" || fail "admin reset not reflected in audit summary"

audit_page=$(curl -fsS -L -b "$jar_admin" -c "$jar_admin" "$base/module.php/ucomfa/admin/audit?target=student")
grep -q 'E2E presencial check' <<< "$audit_page" || fail "audit log missing reset reason"

echo "e2e: 4. Fresh login as student after reset succeeds without MFA..."
after_reset=$(saml_login_and_follow "$jar_post_reset" "$base/module.php/ucomfa/" "student" "studentpass")
grep -q 'My MFA Settings' <<< "$after_reset" || fail "student login after admin reset failed"

echo "e2e: ok"
