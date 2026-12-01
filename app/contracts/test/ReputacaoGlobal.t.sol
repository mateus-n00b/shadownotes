// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.24;

import {ReputacaoGlobal, IVerificadorPredicado} from "../src/ReputacaoGlobal.sol";

// Cheatcodes mínimos do Foundry (dispensa a forge-std)
interface Vm {
    function prank(address) external;
    function expectRevert(bytes4) external;
}

contract VerificadorFalso is IVerificadorPredicado {
    bool public resposta = true;
    uint256[3] public ultimo;

    function definir(bool r) external {
        resposta = r;
    }

    function verifyProof(uint256[2] calldata, uint256[2][2] calldata, uint256[2] calldata, uint256[3] calldata s)
        external
        view
        returns (bool)
    {
        s;
        return resposta;
    }
}

contract ReputacaoGlobalTest {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    address constant EMISSOR = address(0xE1);
    address constant OUTRO = address(0xE2);
    bytes32 constant EVENTO = keccak256("pgcomp-2026");

    ReputacaoGlobal rep;
    VerificadorFalso vf;
    uint256[2] a;
    uint256[2][2] b;
    uint256[2] c;

    function setUp() public {
        vf = new VerificadorFalso();
        rep = new ReputacaoGlobal(vf);
        rep.registrarEmissor(EMISSOR, "did:sov:evento");
    }

    function _assert(bool v, string memory msg_) internal pure {
        require(v, msg_);
    }

    function testSomenteGovernancaRegistraEmissor() public {
        vm.prank(OUTRO);
        vm.expectRevert(ReputacaoGlobal.SomenteGovernanca.selector);
        rep.registrarEmissor(OUTRO, "did:x");
    }

    function testEmissorNaoAutorizadoNaoPublica() public {
        vm.prank(OUTRO);
        vm.expectRevert(ReputacaoGlobal.EmissorNaoAutorizado.selector);
        rep.publicarRaiz(EVENTO, 123, 10, bytes32(0));
    }

    function testRaizImutavel() public {
        vm.prank(EMISSOR);
        rep.publicarRaiz(EVENTO, 123, 10, bytes32(uint256(7)));
        vm.prank(EMISSOR);
        vm.expectRevert(ReputacaoGlobal.RaizJaPublicada.selector);
        rep.publicarRaiz(EVENTO, 456, 10, bytes32(0));
        (uint256 r, uint32 f,, address e,) = rep.raizes(EVENTO);
        _assert(r == 123 && f == 10 && e == EMISSOR, "raiz gravada");
    }

    function testRaizForaDoCampo() public {
        vm.prank(EMISSOR);
        vm.expectRevert(ReputacaoGlobal.RaizInvalida.selector);
        rep.publicarRaiz(EVENTO, type(uint256).max, 10, bytes32(0));
    }

    function testEventoDeOutroEmissor() public {
        rep.registrarEmissor(OUTRO, "did:sov:outro");
        vm.prank(EMISSOR);
        rep.registrarCredDef(EVENTO, "ReputacaoEvento", "Th7:3:CL:1:rep");
        vm.prank(OUTRO);
        vm.expectRevert(ReputacaoGlobal.EventoDeOutroEmissor.selector);
        rep.publicarRaiz(EVENTO, 1, 1, bytes32(0));
    }

    function testCredDefValidaAteRevogacao() public {
        vm.prank(EMISSOR);
        rep.registrarCredDef(EVENTO, "ReputacaoEvento", "Th7:3:CL:1:rep");
        _assert(rep.credDefValida(EVENTO, "ReputacaoEvento", "Th7:3:CL:1:rep"), "valida");
        _assert(!rep.credDefValida(EVENTO, "ReputacaoEvento", "outra"), "outra id");
        rep.revogarEmissor(EMISSOR);
        _assert(!rep.credDefValida(EVENTO, "ReputacaoEvento", "Th7:3:CL:1:rep"), "revogada");
    }

    function testPredicadoSemRaiz() public {
        vm.expectRevert(ReputacaoGlobal.EventoSemRaiz.selector);
        rep.verificarPredicado(EVENTO, 300, 1, a, b, c);
    }

    function testConsumirPredicadoUmaVez() public {
        vm.prank(EMISSOR);
        rep.publicarRaiz(EVENTO, 123, 10, bytes32(0));
        _assert(rep.consumirPredicado(EVENTO, 300, 99, a, b, c), "aceito");
        vm.expectRevert(ReputacaoGlobal.DesafioJaUsado.selector);
        rep.consumirPredicado(EVENTO, 300, 99, a, b, c);
    }

    function testProvaInvalida() public {
        vm.prank(EMISSOR);
        rep.publicarRaiz(EVENTO, 123, 10, bytes32(0));
        vf.definir(false);
        _assert(!rep.verificarPredicado(EVENTO, 300, 1, a, b, c), "view falso");
        vm.expectRevert(ReputacaoGlobal.ProvaInvalida.selector);
        rep.consumirPredicado(EVENTO, 300, 1, a, b, c);
    }

    function testEmissorRevogadoInvalidaPredicado() public {
        vm.prank(EMISSOR);
        rep.publicarRaiz(EVENTO, 123, 10, bytes32(0));
        rep.revogarEmissor(EMISSOR);
        _assert(!rep.verificarPredicado(EVENTO, 300, 1, a, b, c), "revogado");
    }
}
