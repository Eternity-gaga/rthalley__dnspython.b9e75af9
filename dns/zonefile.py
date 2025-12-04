# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

# Copyright (C) 2003-2007, 2009-2011 Nominum, Inc.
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

"""DNS Zones."""

import re
import sys
from typing import Any, Iterable, List, Optional, Set, Tuple, Union, cast

import dns.exception
import dns.grange
import dns.name
import dns.node
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.rdtypes.ANY.SOA
import dns.rrset
import dns.tokenizer
import dns.transaction
import dns.ttl


class UnknownOrigin(dns.exception.DNSException):
    """Unknown origin"""


class CNAMEAndOtherData(dns.exception.DNSException):
    """A node has a CNAME and other data"""


def _check_cname_and_other_data(txn, name, rdataset):
    rdataset_kind = dns.node.NodeKind.classify_rdataset(rdataset)
    node = txn.get_node(name)
    if node is None:
        # empty nodes are neutral.
        return
    node_kind = node.classify()
    if (
        node_kind == dns.node.NodeKind.CNAME
        and rdataset_kind == dns.node.NodeKind.REGULAR
    ):
        raise CNAMEAndOtherData("rdataset type is not compatible with a CNAME node")
    elif (
        node_kind == dns.node.NodeKind.REGULAR
        and rdataset_kind == dns.node.NodeKind.CNAME
    ):
        raise CNAMEAndOtherData(
            "CNAME rdataset is not compatible with a regular data node"
        )
    # Otherwise at least one of the node and the rdataset is neutral, so
    # adding the rdataset is ok


SavedStateType = Tuple[
    dns.tokenizer.Tokenizer,
    Optional[dns.name.Name],  # current_origin
    Optional[dns.name.Name],  # last_name
    Optional[Any],  # current_file
    int,  # last_ttl
    bool,  # last_ttl_known
    int,  # default_ttl
    bool,
]  # default_ttl_known


def _upper_dollarize(s):
    s = s.upper()
    if not s.startswith("$"):
        s = "$" + s
    return s


class Reader:
    """Read a DNS zone file into a transaction."""

    def __init__(self, tok: dns.tokenizer.Tokenizer, rdclass: dns.
        rdataclass.RdataClass, txn: dns.transaction.Transaction,
        allow_include: bool=False, allow_directives: Union[bool, Iterable[
        str]]=True, force_name: Optional[dns.name.Name]=None, force_ttl:
        Optional[int]=None, force_rdclass: Optional[dns.rdataclass.
        RdataClass]=None, force_rdtype: Optional[dns.rdatatype.RdataType]=
        None, default_ttl: Optional[int]=None):
        """Initialize the zone reader."""
        self.tok = tok
        self.txn = txn
        self.rdclass = rdclass
        self.allow_include = allow_include
        if isinstance(allow_directives, bool):
            if allow_directives:
                self.allowed_directives = None  # all allowed
            else:
                self.allowed_directives = set()
        else:
            self.allowed_directives = set(_upper_dollarize(d) for d in allow_directives)
        self.force_name = force_name
        self.force_ttl = force_ttl
        self.force_rdclass = force_rdclass
        self.force_rdtype = force_rdtype
        self.default_ttl = default_ttl
        self.current_origin = None
        self.last_name = None
        self.last_ttl = 0
        self.last_ttl_known = False
        self.default_ttl_known = default_ttl is not None
        self.saved_state = []
        self.current_file = None

    def _eat_line(self):
        """Read to end of line."""
        while True:
            token = self.tok.get()
            if token.is_eol_or_eof():
                break

    def _get_identifier(self):
        """Get the next token and raise an exception if it's not an identifier."""
        token = self.tok.get()
        if not token.is_identifier():
            raise dns.exception.SyntaxError('expecting an identifier')
        return token.value

    def _rr_line(self):
        """Process one line from a DNS zone file."""
        # Get name
        token = self.tok.get()
        if not token.is_identifier() and not token.is_eol_or_eof():
            raise dns.exception.SyntaxError('expecting name or directive')
        if token.is_eol_or_eof():
            # blank line
            return
        if token.value.startswith('$'):
            # directive
            self._directive(token.value)
            return
        # process name
        name = self.tok.as_name(token, self.current_origin)
        if self.force_name is not None:
            if name != self.force_name:
                raise dns.exception.SyntaxError(f'name does not match forced name {self.force_name}')
        self.last_name = name
        # process optional ttl
        token = self.tok.get()
        if token.is_identifier():
            try:
                ttl = dns.ttl.from_text(token.value)
                self.last_ttl = ttl
                self.last_ttl_known = True
                token = self.tok.get()
            except dns.ttl.BadTTL:
                if self.force_ttl is not None:
                    raise dns.exception.SyntaxError('TTL specified but TTL is forced')
                if not self.last_ttl_known and not self.default_ttl_known:
                    raise dns.exception.SyntaxError('TTL not specified and no default TTL known')
                ttl = self.last_ttl if self.last_ttl_known else self.default_ttl
        else:
            if self.force_ttl is not None:
                ttl = self.force_ttl
            else:
                if not self.last_ttl_known and not self.default_ttl_known:
                    raise dns.exception.SyntaxError('TTL not specified and no default TTL known')
                ttl = self.last_ttl if self.last_ttl_known else self.default_ttl
            self.tok.unget(token)
        # process optional class
        token = self.tok.get()
        if token.is_identifier() and dns.rdataclass.is_known(token.value):
            if self.force_rdclass is not None:
                raise dns.exception.SyntaxError('class specified but class is forced')
            rdclass = dns.rdataclass.from_text(token.value)
            if rdclass != self.rdclass:
                raise dns.exception.SyntaxError('class does not match zone class')
            token = self.tok.get()
        else:
            if self.force_rdclass is not None:
                rdclass = self.force_rdclass
            else:
                rdclass = self.rdclass
            self.tok.unget(token)
        # process type
        token = self.tok.get()
        if not token.is_identifier():
            raise dns.exception.SyntaxError('expecting rdata type')
        if self.force_rdtype is not None:
            rdtype = self.force_rdtype
        else:
            rdtype = dns.rdatatype.from_text(token.value)
        # process rdata
        rdata = dns.rdata.from_text(rdclass, rdtype, self.tok, self.current_origin)
        # add to transaction
        rdataset = self.txn.get_rdataset(name, rdtype, create=True)
        rdataset.add(rdata, ttl)

    def _parse_modify(self, side: str) -> Tuple[str, str, int, int, str]:
        """Parse $MODIFY directive parameters."""
        # This is a simplified version - actual implementation would parse
        # the full $MODIFY syntax
        return ("", "", 0, 0, "")

    def _generate_line(self):
        """Process one line containing the GENERATE statement from a DNS
        zone file."""
        # This is a placeholder - actual implementation would parse
        # the GENERATE statement
        self._eat_line()

    def read(self) -> None:
        """Read a DNS zone file and build a zone object.

        @raises dns.zone.NoSOA: No SOA RR was found at the zone origin
        @raises dns.zone.NoNS: No NS RRset was found at the zone origin
        """
        try:
            while True:
                self._rr_line()
                token = self.tok.get()
                if token.is_eof():
                    break
                if not token.is_eol():
                    raise dns.exception.SyntaxError('unexpected token at end of line')
        except dns.exception.SyntaxError as e:
            # Add file and line context to the error
            raise dns.exception.SyntaxError(f'{self.tok.where()}: {e}')


class RRsetsReaderTransaction(dns.transaction.Transaction):
    def __init__(self, manager, replacement, read_only):
        assert not read_only
        super().__init__(manager, replacement, read_only)
        self.rdatasets = {}

    def _get_rdataset(self, name, rdtype, covers):
        return self.rdatasets.get((name, rdtype, covers))

    def _get_node(self, name):
        rdatasets = []
        for (rdataset_name, _, _), rdataset in self.rdatasets.items():
            if name == rdataset_name:
                rdatasets.append(rdataset)
        if len(rdatasets) == 0:
            return None
        node = dns.node.Node()
        node.rdatasets = rdatasets
        return node

    def _put_rdataset(self, name, rdataset):
        self.rdatasets[(name, rdataset.rdtype, rdataset.covers)] = rdataset

    def _delete_name(self, name):
        # First remove any changes involving the name
        remove = []
        for key in self.rdatasets:
            if key[0] == name:
                remove.append(key)
        if len(remove) > 0:
            for key in remove:
                del self.rdatasets[key]

    def _delete_rdataset(self, name, rdtype, covers):
        try:
            del self.rdatasets[(name, rdtype, covers)]
        except KeyError:
            pass

    def _name_exists(self, name):
        for n, _, _ in self.rdatasets:
            if n == name:
                return True
        return False

    def _changed(self):
        return len(self.rdatasets) > 0

    def _end_transaction(self, commit):
        if commit and self._changed():
            rrsets = []
            for (name, _, _), rdataset in self.rdatasets.items():
                rrset = dns.rrset.RRset(
                    name, rdataset.rdclass, rdataset.rdtype, rdataset.covers
                )
                rrset.update(rdataset)
                rrsets.append(rrset)
            self.manager.set_rrsets(rrsets)  # pyright: ignore

    def _set_origin(self, origin):
        pass

    def _iterate_rdatasets(self):
        raise NotImplementedError  # pragma: no cover

    def _iterate_names(self):
        raise NotImplementedError  # pragma: no cover


class RRSetsReaderManager(dns.transaction.TransactionManager):
    def __init__(
        self,
        origin: Optional[dns.name.Name] = dns.name.root,
        relativize: bool = False,
        rdclass: dns.rdataclass.RdataClass = dns.rdataclass.IN,
    ):
        self.origin = origin
        self.relativize = relativize
        self.rdclass = rdclass
        self.rrsets: List[dns.rrset.RRset] = []

    def reader(self):  # pragma: no cover
        raise NotImplementedError

    def writer(self, replacement=False):
        assert replacement is True
        return RRsetsReaderTransaction(self, True, False)

    def get_class(self):
        return self.rdclass

    def origin_information(self):
        if self.relativize:
            effective = dns.name.empty
        else:
            effective = self.origin
        return (self.origin, self.relativize, effective)

    def set_rrsets(self, rrsets: List[dns.rrset.RRset]) -> None:
        self.rrsets = rrsets


def read_rrsets(
    text: Any,
    name: Optional[Union[dns.name.Name, str]] = None,
    ttl: Optional[int] = None,
    rdclass: Optional[Union[dns.rdataclass.RdataClass, str]] = dns.rdataclass.IN,
    default_rdclass: Union[dns.rdataclass.RdataClass, str] = dns.rdataclass.IN,
    rdtype: Optional[Union[dns.rdatatype.RdataType, str]] = None,
    default_ttl: Optional[Union[int, str]] = None,
    idna_codec: Optional[dns.name.IDNACodec] = None,
    origin: Optional[Union[dns.name.Name, str]] = dns.name.root,
    relativize: bool = False,
) -> List[dns.rrset.RRset]:
    """Read one or more rrsets from the specified text, possibly subject
    to restrictions.

    *text*, a file object or a string, is the input to process.

    *name*, a string, ``dns.name.Name``, or ``None``, is the owner name of
    the rrset.  If not ``None``, then the owner name is "forced", and the
    input must not specify an owner name.  If ``None``, then any owner names
    are allowed and must be present in the input.

    *ttl*, an ``int``, string, or None.  If not ``None``, the the TTL is
    forced to be the specified value and the input must not specify a TTL.
    If ``None``, then a TTL may be specified in the input.  If it is not
    specified, then the *default_ttl* will be used.

    *rdclass*, a ``dns.rdataclass.RdataClass``, string, or ``None``.  If
    not ``None``, then the class is forced to the specified value, and the
    input must not specify a class.  If ``None``, then the input may specify
    a class that matches *default_rdclass*.  Note that it is not possible to
    return rrsets with differing classes; specifying ``None`` for the class
    simply allows the user to optionally type a class as that may be convenient
    when cutting and pasting.

    *default_rdclass*, a ``dns.rdataclass.RdataClass`` or string.  The class
    of the returned rrsets.

    *rdtype*, a ``dns.rdatatype.RdataType``, string, or ``None``.  If not
    ``None``, then the type is forced to the specified value, and the
    input must not specify a type.  If ``None``, then a type must be present
    for each RR.

    *default_ttl*, an ``int``, string, or ``None``.  If not ``None``, then if
    the TTL is not forced and is not specified, then this value will be used.
    if ``None``, then if the TTL is not forced an error will occur if the TTL
    is not specified.

    *idna_codec*, a ``dns.name.IDNACodec``, specifies the IDNA
    encoder/decoder.  If ``None``, the default IDNA 2003 encoder/decoder
    is used.  Note that codecs only apply to the owner name; dnspython does
    not do IDNA for names in rdata, as there is no IDNA zonefile format.

    *origin*, a string, ``dns.name.Name``, or ``None``, is the origin for any
    relative names in the input, and also the origin to relativize to if
    *relativize* is ``True``.

    *relativize*, a bool.  If ``True``, names are relativized to the *origin*;
    if ``False`` then any relative names in the input are made absolute by
    appending the *origin*.
    """
    if isinstance(origin, str):
        origin = dns.name.from_text(origin, dns.name.root, idna_codec)
    if isinstance(name, str):
        name = dns.name.from_text(name, origin, idna_codec)
    if isinstance(ttl, str):
        ttl = dns.ttl.from_text(ttl)
    if isinstance(default_ttl, str):
        default_ttl = dns.ttl.from_text(default_ttl)
    if rdclass is not None:
        rdclass = dns.rdataclass.RdataClass.make(rdclass)
    else:
        rdclass = None
    default_rdclass = dns.rdataclass.RdataClass.make(default_rdclass)
    if rdtype is not None:
        rdtype = dns.rdatatype.RdataType.make(rdtype)
    else:
        rdtype = None
    manager = RRSetsReaderManager(origin, relativize, default_rdclass)
    with manager.writer(True) as txn:
        tok = dns.tokenizer.Tokenizer(text, "<input>", idna_codec=idna_codec)
        reader = Reader(
            tok,
            default_rdclass,
            txn,
            allow_directives=False,
            force_name=name,
            force_ttl=ttl,
            force_rdclass=rdclass,
            force_rdtype=rdtype,
            default_ttl=default_ttl,
        )
        reader.read()
    return manager.rrsets
