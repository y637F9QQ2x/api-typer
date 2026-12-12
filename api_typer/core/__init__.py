"""Pure-Python core of API Typer (standard library only, no Binary Ninja imports).

Modules:

* :mod:`.models` -- data model (values, destinations, call sites, results)
* :mod:`.normalizer` -- canonical API and module names
* :mod:`.specs` -- argument layouts of the known resolution APIs
* :mod:`.ordinals` -- ordinal -> name lookup (tables supplied by the caller)
* :mod:`.reader` -- bounds-checked reads of untrusted memory
* :mod:`.resolver` -- the resolution engine
* :mod:`.struct_builder` -- pointer tables -> structure layouts
* :mod:`.fuzzy_rank` -- fuzzy matching for the API picker
* :mod:`.serialize` -- versioned JSON results format
* :mod:`.report` -- comments and reports
"""
