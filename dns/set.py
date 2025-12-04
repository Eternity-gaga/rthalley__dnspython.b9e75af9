# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

# Copyright (C) 2003-2017 Nominum, Inc.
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

import itertools


class Set:
    """A simple set class.

    This class was originally used to deal with python not having a set class, and
    originally the class used lists in its implementation.  The ordered and indexable
    nature of RRsets and Rdatasets is unfortunately widely used in dnspython
    applications, so for backwards compatibility sets continue to be a custom class, now
    based on an ordered dictionary.
    """
    __slots__ = ['items']

    def __init__(self, items=None):
        """Initialize the set.

        *items*, an iterable or ``None``, the initial set of items.
        """
        self.items = {}
        if items is not None:
            for item in items:
                self.items[item] = None

    def __repr__(self):
        if not self:
            return 'Set()'
        return 'Set({' + ', '.join(repr(x) for x in self) + '})'

    def add(self, item):
        """Add an item to the set."""
        self.items[item] = None

    def remove(self, item):
        """Remove an item from the set."""
        if item not in self.items:
            raise KeyError(item)
        del self.items[item]

    def discard(self, item):
        """Remove an item from the set if present."""
        if item in self.items:
            del self.items[item]

    def pop(self):
        """Remove an arbitrary item from the set."""
        if not self.items:
            raise KeyError('pop from empty set')
        item = next(iter(self.items))
        del self.items[item]
        return item

    def _clone(self) -> 'Set':
        """Make a (shallow) copy of the set."""
        clone = self.__class__()
        clone.items = self.items.copy()
        return clone

    def __copy__(self):
        """Make a (shallow) copy of the set."""
        return self._clone()

    def copy(self):
        """Make a (shallow) copy of the set."""
        return self._clone()

    def union_update(self, other):
        """Update the set, adding any elements from other which are not
        already in the set.
        """
        for item in other:
            self.add(item)

    def intersection_update(self, other):
        """Update the set, removing any elements from other which are not
        in both sets.
        """
        other_set = Set(other)
        for item in list(self):
            if item not in other_set:
                del self.items[item]

    def difference_update(self, other):
        """Update the set, removing any elements from other which are in
        the set.
        """
        for item in other:
            self.discard(item)

    def symmetric_difference_update(self, other):
        """Update the set, retaining only elements unique to both sets."""
        other_set = Set(other)
        to_add = []
        for item in other_set:
            if item in self:
                del self.items[item]
            else:
                to_add.append(item)
        for item in to_add:
            self.add(item)

    def union(self, other):
        """Return a new set which is the union of ``self`` and ``other``."""
        result = self._clone()
        result.union_update(other)
        return result

    def intersection(self, other):
        """Return a new set which is the intersection of ``self`` and
        ``other``.
        """
        result = self._clone()
        result.intersection_update(other)
        return result

    def difference(self, other):
        """Return a new set which ``self`` - ``other``, i.e. the items
        in ``self`` which are not also in ``other``.
        """
        result = self._clone()
        result.difference_update(other)
        return result

    def symmetric_difference(self, other):
        """Return a new set which (``self`` - ``other``) | (``other``
        - ``self), ie: the items in either ``self`` or ``other`` which
        are not contained in their intersection.
        """
        result = self._clone()
        result.symmetric_difference_update(other)
        return result

    def __or__(self, other):
        return self.union(other)

    def __and__(self, other):
        return self.intersection(other)

    def __add__(self, other):
        return self.union(other)

    def __sub__(self, other):
        return self.difference(other)

    def __xor__(self, other):
        return self.symmetric_difference(other)

    def __ior__(self, other):
        self.union_update(other)
        return self

    def __iand__(self, other):
        self.intersection_update(other)
        return self

    def __iadd__(self, other):
        self.union_update(other)
        return self

    def __isub__(self, other):
        self.difference_update(other)
        return self

    def __ixor__(self, other):
        self.symmetric_difference_update(other)
        return self

    def update(self, other):
        """Update the set, adding any elements from other which are not
        already in the set.
        """
        self.union_update(other)

    def clear(self):
        """Make the set empty."""
        self.items.clear()

    def __eq__(self, other):
        if not isinstance(other, (Set, set)):
            return False
        return len(self) == len(other) and all(item in other for item in self)

    def __ne__(self, other):
        return not (self == other)

    def __len__(self):
        return len(self.items)

    def __iter__(self):
        return iter(self.items)

    def __getitem__(self, i):
        return list(self.items)[i]

    def __delitem__(self, i):
        item = list(self.items)[i]
        del self.items[item]

    def issubset(self, other):
        """Is this set a subset of *other*?"""
        other_set = Set(other) if not isinstance(other, (Set, set)) else other
        return all(item in other_set for item in self)

    def issuperset(self, other):
        """Is this set a superset of *other*?"""
        other_set = Set(other) if not isinstance(other, (Set, set)) else other
        return all(item in self for item in other_set)

    def isdisjoint(self, other):
        """Return True if the set has no elements in common with other."""
        other_set = Set(other) if not isinstance(other, (Set, set)) else other
        return not any(item in other_set for item in self)
