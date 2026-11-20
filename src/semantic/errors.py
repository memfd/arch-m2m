"""Errors are explicit capability/refusal results, never silent omissions."""


class SemanticError(RuntimeError):
    pass


class InvalidState(SemanticError):
    pass


class UnsupportedState(SemanticError):
    pass


class OwnershipError(SemanticError):
    pass
