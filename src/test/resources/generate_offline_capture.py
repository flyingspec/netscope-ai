"""Regenerate the deterministic DNS, HTTP and TLS fixture with Python 3."""
from pathlib import Path
from struct import pack, unpack


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return ~total & 0xffff


def frame(number, source_port, dest_port, payload):
    src = bytes([192, 0, 2, 1])
    dst = bytes([198, 51, 100, 2])
    if dest_port == 53:
        protocol = 17
        transport = pack("!HHHH", source_port, dest_port, 8 + len(payload), 0)
        checksum_offset = 6
    else:
        protocol = 6
        transport = pack("!HHIIHHHH", source_port, dest_port, 1, 1, 0x5018, 8192, 0, 0)
        checksum_offset = 16
    segment = bytearray(transport + payload)
    pseudo_header = src + dst + pack("!BBH", 0, protocol, len(segment))
    segment[checksum_offset:checksum_offset + 2] = pack("!H", checksum(pseudo_header + segment) or 0xffff)
    ip = bytearray(pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(segment), number, 0, 64, protocol, 0, src, dst))
    ip[10:12] = pack("!H", checksum(ip))
    ethernet = bytes.fromhex("020000000002 020000000001 0800")
    return ethernet + ip + segment


def vector(data, length_bytes=2):
    return len(data).to_bytes(length_bytes, "big") + data


def client_hello(host):
    server_name = b"\x00" + vector(host)
    extension = b"\x00\x00" + vector(vector(server_name))
    # TLS 1.2, fixed random, empty session ID, one cipher suite and null compression.
    body = b"\x03\x03" + bytes(range(32)) + b"\x00\x00\x02\x00\x2f\x01\x00" + vector(extension)
    handshake = b"\x01" + vector(body, 3)
    return b"\x16\x03\x03" + vector(handshake)


def main():
    question = b"\x07allowed\x04test\x00" + pack("!HH", 1, 1)
    dns = pack("!6H", 1, 0x0100, 1, 0, 0, 0) + question
    frames = [
        frame(1, 50001, 53, dns),
        frame(2, 50002, 80, b"GET / HTTP/1.1\r\nHost: web.test\r\n\r\n"),
        frame(3, 50003, 443, client_hello(b"blocked.test")),
        frame(4, 50004, 443, client_hello(b"allowed.test")),
    ]
    with Path(__file__).with_name("offline.pcap").open("wb") as output:
        output.write(pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for index, packet in enumerate(frames):
            output.write(pack("<IIII", 1700000000, index * 1000, len(packet), len(packet)))
            output.write(packet)


if __name__ == "__main__":
    main()
