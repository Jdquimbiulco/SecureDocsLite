"""Módulo 1: Usuarios y autenticación (Juan)."""

from flask import Blueprint

bp = Blueprint(
    "m1_auth",
    __name__,
    template_folder="templates",
)

from app.modules.m1_auth import routes  # noqa: E402, F401
