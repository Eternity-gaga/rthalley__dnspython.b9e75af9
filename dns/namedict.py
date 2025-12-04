# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

# Copyright (C) 2003-2017 Nominum, Inc.
# Copyright (C) 2016 Coresec Systems AB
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
#
# THE SOFTWARE IS PROVIDED "AS IS" AND CORESEC SYSTEMS AB DISCLAIMS ALL
# WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED
# WARRANTIES OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL CORESEC
# SYSTEMS AB BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR
# CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS
# OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT,
# NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION
# WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

"""DNS name dictionary"""

# pylint seems to be confused about this one!
from collections.abc import MutableMapping  # pylint: disable=no-name-in-module

import dns.name


class NameDict(MutableMapping):
    """A dictionary whose keys are dns.name.Name objects.

    In addition to being like a regular Python dictionary, this
    dictionary can also get the deepest match for a given key.
    """
    __slots__ = ['max_depth', 'max_depth_items', '__store']

    def __init__(self, *args, **kwargs):
        self.__store = {}
        self.max_depth = 0
        self.max_depth_items = []
        self.update(dict(*args, **kwargs))

    def __update_max_depth(self, key):
        depth = len(key.labels)
        if depth > self.max_depth:
            self.max_depth = depth
            self.max_depth_items = [key]
        elif depth == self.max_depth:
            self.max_depth_items.append(key)

    def __getitem__(self, key):
        return self.__store[key]

    def __setitem__(self, key, value):
        if not isinstance(key, dns.name.Name):
            raise ValueError("NameDict keys must be dns.name.Name objects")
        if key not in self.__store:
            self.__update_max_depth(key)
        self.__store[key] = value

    def __delitem__(self, key):
        del self.__store[key]
        if key in self.max_depth_items:
            self.max_depth_items.remove(key)
            if not self.max_depth_items:
                self._recalculate_max_depth()

    def _recalculate_max_depth(self):
        if not self.__store:
            self.max_depth = 0
            self.max_depth_items = []
            return
        max_depth = 0
        max_depth_items = []
        for key in self.__store:
            depth = len(key.labels)
            if depth > max_depth:
                max_depth = depth
                max_depth_items = [key]
            elif depth == max_depth:
                max_depth_items.append(key)
        self.max_depth = max_depth
        self.max_depth_items = max_depth_items

    def __iter__(self):
        return iter(self.__store)

    def __len__(self):
        return len(self.__store)

    def has_key(self, key):
        return key in self.__store

    def get_deepest_match(self, name):
        if not isinstance(name, dns.name.Name):
            raise ValueError("name must be a dns.name.Name")
        best_match = None
        best_key = None
        for key in self.__store:
            if name == key or name.is_subdomain(key):
                if best_match is None or len(key.labels) > len(best_match.labels):
                    best_match = key
                    best_key = key
        if best_match is not None:
            return (best_key, self.__store[best_key])
        raise KeyError(name)
