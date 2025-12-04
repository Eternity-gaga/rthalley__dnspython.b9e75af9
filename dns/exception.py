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

"""Common DNS Exceptions.

Dnspython modules may also define their own exceptions, which will
always be subclasses of ``DNSException``.
"""


from typing import Optional, Set


class DNSException(Exception):
    """Abstract base class shared by all dnspython exceptions.

    It supports two basic modes of operation:

    a) Old/compatible mode is used if ``__init__`` was called with
    empty *kwargs*.  In compatible mode all *args* are passed
    to the standard Python Exception class as before and all *args* are
    printed by the standard ``__str__`` implementation.  Class variable
    ``msg`` (or doc string if ``msg`` is ``None``) is returned from ``str()``
    if *args* is empty.

    b) New/parametrized mode is used if ``__init__`` was called with
    non-empty *kwargs*.
    In the new mode *args* must be empty and all kwargs must match
    those set in class variable ``supp_kwargs``. All kwargs are stored inside
    ``self.kwargs`` and used in a new ``__str__`` implementation to construct
    a formatted message based on the ``fmt`` class variable, a ``string``.

    In the simplest case it is enough to override the ``supp_kwargs``
    and ``fmt`` class variables to get nice parametrized messages.
    """
    msg: Optional[str] = None
    supp_kwargs: Set[str] = set()
    fmt: Optional[str] = None

    def __init__(self, *args, **kwargs):
        self.kwargs = {}
        self._check_params(*args, **kwargs)
        if kwargs:
            self._check_kwargs(**kwargs)
            formatted_kwargs = self._fmt_kwargs(**kwargs)
            self.kwargs.update(formatted_kwargs)
        super().__init__(*args)

    def _check_params(self, *args, **kwargs):
        if args and kwargs:
            raise TypeError("Cannot mix args and kwargs in DNSException")
        if kwargs and args:
            raise TypeError("Cannot mix args and kwargs in DNSException")
        if kwargs and not self.supp_kwargs:
            raise TypeError(f"{self.__class__.__name__} does not support kwargs")

    def _check_kwargs(self, **kwargs):
        for kw in kwargs:
            if kw not in self.supp_kwargs:
                raise TypeError(f"Unsupported keyword argument '{kw}' for {self.__class__.__name__}")

    def _fmt_kwargs(self, **kwargs):
        return kwargs

    def __str__(self):
        if self.kwargs:
            if self.fmt is None:
                return super().__str__()
            try:
                return self.fmt.format(**self.kwargs)
            except (KeyError, ValueError):
                return super().__str__()
        elif self.args:
            return super().__str__()
        else:
            return self.msg if self.msg is not None else self.__doc__ or ""


class FormError(DNSException):
    """DNS message is malformed."""


class SyntaxError(DNSException):
    """Text input is malformed."""


class UnexpectedEnd(SyntaxError):
    """Text input ended unexpectedly."""


class TooBig(DNSException):
    """The DNS message is too big."""


class Timeout(DNSException):
    """The DNS operation timed out."""

    supp_kwargs = {"timeout"}
    fmt = "The DNS operation timed out after {timeout:.3f} seconds"

    # We do this as otherwise mypy complains about unexpected keyword argument
    # idna_exception
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)


class UnsupportedAlgorithm(DNSException):
    """The DNSSEC algorithm is not supported."""


class AlgorithmKeyMismatch(UnsupportedAlgorithm):
    """The DNSSEC algorithm is not supported for the given key type."""


class ValidationFailure(DNSException):
    """The DNSSEC signature is invalid."""


class DeniedByPolicy(DNSException):
    """Denied by DNSSEC policy."""


class ExceptionWrapper:
    def __init__(self, exception_class):
        self.exception_class = exception_class

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if exc_type is not None and not isinstance(exc_val, self.exception_class):
            raise self.exception_class(str(exc_val)) from exc_val
        return False
