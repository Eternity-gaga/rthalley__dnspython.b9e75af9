# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

# This implementation of the immutable decorator requires python >=
# 3.7, and is significantly more storage efficient when making classes
# with slots immutable.  It's also faster.

import contextvars
import inspect

_in__init__ = contextvars.ContextVar("_immutable_in__init__", default=False)


class _Immutable:
    """Immutable mixin class"""

    # We set slots to the empty list to say "we don't have any attributes".
    # We do this so that if we're mixed in with a class with __slots__, we
    # don't cause a __dict__ to be added which would waste space.

    __slots__ = ()

    def __setattr__(self, name, value):
        if _in__init__.get() is not self:
            raise TypeError("object doesn't support attribute assignment")
        else:
            super().__setattr__(name, value)

    def __delattr__(self, name):
        if _in__init__.get() is not self:
            raise TypeError("object doesn't support attribute assignment")
        else:
            super().__delattr__(name)


def _immutable_init(f):
    def nf(*args, **kwargs):
        previous = _in__init__.set(args[0])
        try:
            # call the actual __init__
            f(*args, **kwargs)
        finally:
            _in__init__.reset(previous)

    nf.__signature__ = inspect.signature(f)  # pyright: ignore
    return nf


def immutable(cls):
    """Make a class immutable after initialization by mixing in _Immutable and
    wrapping __init__ with _immutable_init.
    """
    # Get the original slots or empty tuple if none exist
    slots = list(cls.__slots__) if hasattr(cls, '__slots__') else []
    # Add any slots from _Immutable (though it's empty in this case)
    slots.extend(getattr(_Immutable, '__slots__', ()))
    # Remove duplicates while preserving order
    slots = list(dict.fromkeys(slots))
    
    # Create the new class
    class Wrapped(cls, _Immutable):
        if slots:
            __slots__ = slots
        
        @_immutable_init
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
    
    # Copy over the original class name and docstring
    Wrapped.__name__ = cls.__name__
    Wrapped.__qualname__ = cls.__qualname__
    Wrapped.__doc__ = cls.__doc__
    Wrapped.__module__ = cls.__module__
    
    return Wrapped
