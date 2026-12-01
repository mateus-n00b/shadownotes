"""Jornada real contra von-network, ACA-Py, Anvil e OpenFHE (make infra implantar;
evento com janelas curtas e carteira rodando, evento recém-criado). Ver scripts/demo.py."""
import importlib.util
from pathlib import Path

import pytest


@pytest.mark.integracao
async def test_jornada_real():
    spec = importlib.util.spec_from_file_location("demo", Path(__file__).parents[1] / "scripts" / "demo.py")
    demo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(demo)
    await demo.main()
