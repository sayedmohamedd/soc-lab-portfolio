import os

from conftest import DATA, read_expected
from triagekit import iocs, readers


def test_duplicates_and_case_give_one_entry():
    result = iocs.extract_iocs("hit 203.0.113.45 and again 203.0.113.45, FILES.EXAMPLE.NET files.example.net")
    assert result["ip"] == ["203.0.113.45"]
    assert result["domain"] == ["files.example.net"]


def test_empty_input_gives_empty_lists():
    assert iocs.extract_iocs("") == {"ip": [], "domain": [], "md5": [], "sha1": [], "sha256": []}


def test_invalid_ip_is_rejected():
    assert iocs.extract_ips("build 999.10.10.10 started") == []


def test_five_group_dotted_number_is_not_cut_into_an_ip():
    assert iocs.extract_ips("agent version 10.1.2.3.4 installed") == []


def test_sha256_does_not_produce_an_md5_or_sha1():
    sha256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    result = iocs.extract_iocs(f"hash {sha256}")
    assert result["sha256"] == [sha256]
    assert result["md5"] == [] and result["sha1"] == []


def test_cut_off_hash_is_not_a_hash():
    assert iocs.extract_hashes("900150983cd24fb0d6963f7d28e17f7")["md5"] == []   # 31 characters


def test_defanged_ip_and_url_are_refanged_inside_the_script():
    result = iocs.extract_iocs("see 203[.]0[.]113[.]99 and hxxp://login-check[.]example[.]com/verify")
    assert result["ip"] == ["203.0.113.99"]
    assert result["domain"] == ["login-check.example.com"]


def test_file_names_that_look_like_domains_are_ignored():
    assert iocs.extract_domains("ran powershell.exe then opened invoice.pdf from files.example.net") == ["files.example.net"]


def test_ips_come_out_in_numeric_order():
    assert iocs.extract_ips("192.0.2.10 192.0.2.9 192.0.2.100") == ["192.0.2.9", "192.0.2.10", "192.0.2.100"]


def test_report_defangs_iocs():
    assert iocs.defang("203.0.113.45") == "203[.]0[.]113[.]45"
    assert iocs.defang("files.example.net") == "files[.]example[.]net"


def test_whole_notes_file_matches_hand_written_expected_iocs():
    text = readers.read_text(os.path.join(DATA, "notes.txt"))
    actual = "".join(f"{kind} {value}\n" for kind, value in iocs.flatten(iocs.extract_iocs(text)))
    assert actual == read_expected("iocs.txt")
