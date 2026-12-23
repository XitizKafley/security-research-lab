from scanner import is_local, password_strength
from tools import check_url
from wifi_audit import channel_congestion, encryption_flags


def test_scope():
    assert is_local("localhost") and is_local("127.0.0.1") and is_local("192.168.1.1")
    assert not is_local("example.com")


def test_password():
    assert password_strength("abc")[1] == "weak"
    assert password_strength("Correct-Horse-Battery-9!")[1] == "strong"


def test_phishing_heuristics():
    assert check_url("http://paypa1-secure-login.example/verify")
    assert check_url("https://www.google.com") == []


def test_wifi_analysis():
    nets = [{"ssid":"home","channel":"6","security":"WPA3"},
            {"ssid":"old","channel":"6","security":"WEP"}]
    assert channel_congestion(nets)["6"] == 2
    assert any("WEP" in f for f in encryption_flags(nets))
