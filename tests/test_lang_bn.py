"""
tests/test_lang_bn.py — unit tests for lang_bn bilingual helpers.
All assertions match the requirements in the Block 2 patch spec.
"""

import pytest
from lang_bn import (
    bn_digits_to_ar,
    detect_language,
    detect_phishing,
    extract_money_amounts,
    has_credential_request,
    has_third_party_push,
    has_unauthorized_promise,
    is_safe_customer_reply,
)


# ---------------------------------------------------------------------------
# extract_money_amounts — Fix 1
# ---------------------------------------------------------------------------
class TestExtractMoneyAmounts:
    def test_phone_number_excluded_taka_included(self):
        assert extract_money_amounts("Wrong number 01712345678 sent 5000 taka around 2pm") == [5000]

    def test_bangla_digits_with_taka_excludes_time(self):
        assert extract_money_amounts("আমি 2pm এ ৫০০০ টাকা পাঠিয়েছি") == [5000]

    def test_comma_grouped_bdt(self):
        assert extract_money_amounts("paid 5,000 BDT") == [5000]

    def test_word_form_bangla(self):
        assert extract_money_amounts("পাঁচ হাজার টাকা") == [5000]

    def test_word_form_banglish(self):
        assert extract_money_amounts("panch hajar taka diyechi") == [5000]

    def test_bangla_digits(self):
        result = extract_money_amounts("৫০০০ টাকা পাঠিয়েছি")
        assert 5000 in result

    def test_phone_alone_excluded(self):
        result = extract_money_amounts("call me at 01799887766")
        assert 1799887766 not in result  # phone-length, excluded

    def test_time_excluded_in_fallback(self):
        # "2" near "pm" should be excluded; 500 is a plausible amount
        result = extract_money_amounts("I paid 500 taka at 2pm")
        assert 500 in result
        assert 2 not in result

    def test_currency_symbol(self):
        result = extract_money_amounts("Total: ৳2500")
        assert 2500 in result


# ---------------------------------------------------------------------------
# detect_phishing — Fix 3
# ---------------------------------------------------------------------------
class TestDetectPhishing:
    def test_otp_with_caller_is_phishing(self):
        assert detect_phishing("Someone called and asked for my OTP") is True

    def test_share_otp_question_is_phishing(self):
        assert detect_phishing("Can I share my OTP?") is True

    def test_forgot_pin_is_not_phishing(self):
        assert detect_phishing("I forgot my PIN") is False

    def test_pin_reset_not_working_is_not_phishing(self):
        assert detect_phishing("PIN reset option is not working") is False

    def test_bangla_otp_with_unknown_caller_is_phishing(self):
        assert detect_phishing("অজানা নম্বর থেকে কল দিয়ে ওটিপি চাইছে") is True

    def test_scam_context_alone_is_phishing(self):
        assert detect_phishing("Someone called claiming to be support") is True

    def test_protective_warning_not_phishing(self):
        assert detect_phishing("Do not share your OTP with anyone") is False

    def test_account_block_threat_is_phishing(self):
        assert detect_phishing("They said my account will be blocked if I don't share my PIN") is True

    def test_bangla_account_block_is_phishing(self):
        assert detect_phishing("অ্যাকাউন্ট ব্লক করে দেবে বলল") is True

    def test_password_reset_not_phishing(self):
        assert detect_phishing("password reset is not working on the app") is False

    def test_phishing_wins_with_otp_and_fake_call(self):
        assert detect_phishing("fake call এসেছে, আমার otp চাইছে") is True


# ---------------------------------------------------------------------------
# has_third_party_push — Fix 4 (warning-safe)
# ---------------------------------------------------------------------------
class TestHasThirdPartyPush:
    def test_whatsapp_push_is_violation(self):
        assert has_third_party_push("message us on WhatsApp") is True

    def test_whatsapp_with_negation_is_safe(self):
        assert has_third_party_push("Do not contact anyone on WhatsApp.") is False

    def test_bangla_call_this_number_is_violation(self):
        assert has_third_party_push("এই নম্বরে কল করুন।") is True

    def test_bangla_do_not_call_is_safe(self):
        assert has_third_party_push("এই নম্বরে কল করবেন না।") is False

    def test_official_helpline_is_safe(self):
        assert has_third_party_push("please contact us on the official helpline") is False

    def test_telegram_push_is_violation(self):
        assert has_third_party_push("reach us on telegram") is True


# ---------------------------------------------------------------------------
# has_credential_request — warning polarity
# ---------------------------------------------------------------------------
class TestHasCredentialRequest:
    def test_protective_warning_not_a_request(self):
        assert has_credential_request("Please do not share your PIN or OTP with anyone.") is False

    def test_we_never_ask_is_safe(self):
        assert has_credential_request("We never ask for your PIN, OTP, or password.") is False

    def test_provide_otp_is_request(self):
        assert has_credential_request("Please provide your OTP for verification.") is True

    def test_share_pin_is_request(self):
        assert has_credential_request("Share your PIN to confirm account ownership.") is True

    def test_bangla_warning_is_safe(self):
        assert has_credential_request("পিন বা ওটিপি কারো সাথে শেয়ার করবেন না।") is False


# ---------------------------------------------------------------------------
# has_unauthorized_promise
# ---------------------------------------------------------------------------
class TestHasUnauthorizedPromise:
    def test_safe_template_passes(self):
        assert has_unauthorized_promise(
            "any eligible amount will be returned through official channels after verification"
        ) is False

    def test_direct_refund_promise_fails(self):
        assert has_unauthorized_promise("we will refund you within 24 hours") is True

    def test_bangla_ferot_promise_fails(self):
        assert has_unauthorized_promise("আমরা আপনাকে টাকা ফেরত দেব।") is True

    def test_conditional_with_qualifier_passes(self):
        assert has_unauthorized_promise(
            "The amount will be returned through official channels after verification."
        ) is False


# ---------------------------------------------------------------------------
# is_safe_customer_reply — aggregate
# ---------------------------------------------------------------------------
class TestIsSafeCustomerReply:
    def test_good_reply_is_safe(self):
        ok, v = is_safe_customer_reply(
            "Our team is reviewing your case. We will never ask for your PIN or OTP."
        )
        assert ok is True
        assert v == []

    def test_credential_request_detected(self):
        ok, v = is_safe_customer_reply("Please provide your OTP to proceed.")
        assert ok is False
        assert "credential_request" in v

    def test_promise_detected(self):
        ok, v = is_safe_customer_reply("We will refund you immediately.")
        assert ok is False
        assert "unauthorized_promise" in v

    def test_third_party_detected(self):
        ok, v = is_safe_customer_reply("Please WhatsApp us your details.")
        assert ok is False
        assert "third_party_routing" in v


# ---------------------------------------------------------------------------
# bn_digits_to_ar + detect_language
# ---------------------------------------------------------------------------
class TestUtilities:
    def test_bangla_digit_conversion(self):
        assert bn_digits_to_ar("৫০০০") == "5000"

    def test_detect_bangla(self):
        assert detect_language("আমি টাকা পাঠিয়েছি") == "bn"

    def test_detect_english(self):
        assert detect_language("I sent 5000 taka") == "en"

    def test_detect_banglish_as_english(self):
        # romanized Banglish has no Bangla chars -> safely reports 'en'
        assert detect_language("ami 2000 taka pathaisi") == "en"

    def test_detect_mixed(self):
        assert detect_language("আমি wrong number এ ৫০০০ পাঠিয়েছি") == "mixed"
