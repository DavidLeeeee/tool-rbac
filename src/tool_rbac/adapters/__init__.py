"""Framework adapters. Each one imports its framework lazily and is optional.

* :mod:`tool_rbac.adapters.fastmcp` - ``pip install tool-rbac[fastmcp]``
* :mod:`tool_rbac.adapters.langgraph` - ``pip install tool-rbac[langgraph]``
* :mod:`tool_rbac.adapters.langchain` - ``pip install tool-rbac[langchain]``

The core package never imports this subpackage.
"""
