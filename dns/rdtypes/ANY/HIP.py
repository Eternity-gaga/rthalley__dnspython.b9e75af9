# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

# Copyright (C) 2010, 2011 Nominum, Inc.
#
# Permission to use, copy, modify, and distribute this software and its
# documentation for any purpose with or without fee is hereby granted,
# provided that the above copyright notice and this permission notice
# appear in all copies.
#
# THE SOFTWARE IS PROVIDED "AS IS" AND NOMINUM DISCLAIMS ALL WARRANTIES
# WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL NOMINUM BE LIABLE FOR
# ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
# WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
# ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT
# OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

import base64
import binascii
import struct

import dns.exception
import dns.immutable
import dns.rdata
import dns.rdatatype


@dns.immutable.immutable
class HIP(dns.rdata.Rdata):
    """HIP record"""
    __slots__ = ['hit', 'algorithm', 'key', 'servers']

    def __init__(self, rdclass, rdtype, hit, algorithm, key, servers):
        super().__init__(rdclass, rdtype)
        self.hit = self._as_bytes(hit, 0, 255, 'hit')
        self.algorithm = self._as_uint8(algorithm)
        self.key = self._as_bytes(key, 0, 65535, 'key')
        self.servers = []
        for server in servers:
            self.servers.append(self._as_name(server))

    def to_text(self, origin=None, relativize=True, **kw):
        hit = binascii.hexlify(self.hit).decode()
        key = base64.b64encode(self.key).decode()
        text = "%s %d %s" % (hit, self.algorithm, key)
        for server in self.servers:
            text += " " + server.choose_relativity(origin, relativize).to_text()
        return text

    @classmethod
    def from_text(cls, rdclass, rdtype, tok, origin=None, relativize=True,
        relativize_to=None):
        hit = tok.get_string()
        try:
            hit = binascii.unhexlify(hit.encode())
        except binascii.Error:
            raise dns.exception.SyntaxError('invalid HIT hex')
        algorithm = tok.get_uint8()
        key = tok.get_string()
        try:
            key = base64.b64decode(key.encode())
        except binascii.Error:
            raise dns.exception.SyntaxError('invalid key base64')
        servers = []
        while True:
            token = tok.get().unescape()
            if token.is_eol_or_eof():
                break
            server = token.value
            servers.append(dns.name.from_text(server, origin, relativize,
                                             relativize_to))
        return cls(rdclass, rdtype, hit, algorithm, key, servers)

    def _to_wire(self, file, compress=None, origin=None, canonicalize=False):
        file.write(struct.pack('!B', len(self.hit)))
        file.write(self.hit)
        file.write(struct.pack('!B', self.algorithm))
        file.write(struct.pack('!H', len(self.key)))
        file.write(self.key)
        for server in self.servers:
            server.to_wire(file, compress, origin, canonicalize)

    @classmethod
    def from_wire_parser(cls, rdclass, rdtype, parser, origin=None):
        hit_len = parser.get_uint8()
        hit = parser.get_bytes(hit_len)
        algorithm = parser.get_uint8()
        key_len = parser.get_uint16()
        key = parser.get_bytes(key_len)
        servers = []
        while parser.remaining() > 0:
            server = parser.get_name(origin)
            servers.append(server)
        return cls(rdclass, rdtype, hit, algorithm, key, servers)
