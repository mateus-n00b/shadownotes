// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.24;

/// Verificador Groth16 do circuito de predicado (gerado pelo snarkjs).
interface IVerificadorPredicado {
    function verifyProof(
        uint256[2] calldata a,
        uint256[2][2] calldata b,
        uint256[2] calldata c,
        uint256[3] calldata sinais // [raiz, tau, desafio]
    ) external view returns (bool);
}

/// Contrato global de reputação do ShadowNotes (camada 1 da arquitetura).
///
/// - A governança autoriza emissores (servidores de evento).
/// - Cada emissor publica, uma única vez por evento, a raiz de Merkle das folhas
///   Poseidon(Γ, s, C_id) e as credential definitions AnonCreds que emitiu.
/// - Qualquer verificador confere um predicado Γ >= τ contra a raiz publicada,
///   sem depender do operador do evento.
contract ReputacaoGlobal {
    // ordem do campo escalar da BN254 (r), usada para validar entradas
    uint256 internal constant R =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    struct Emissor {
        bool ativo;
        string did;
    }

    struct Raiz {
        uint256 raiz;
        uint32 folhas;
        bytes32 regra; // hash dos parâmetros da regra de reputação
        address emissor;
        uint64 bloco;
    }

    address public governanca;
    IVerificadorPredicado public immutable verificador;

    mapping(address => Emissor) public emissores;
    mapping(bytes32 => address) public donoEvento;
    mapping(bytes32 => Raiz) public raizes;
    mapping(bytes32 => mapping(bytes32 => string)) private credDefs;
    mapping(bytes32 => bool) public desafioConsumido;

    event EmissorRegistrado(address indexed emissor, string did, bool ativo);
    event CredDefRegistrada(bytes32 indexed evento, bytes32 indexed tipo, string credDefId);
    event RaizPublicada(bytes32 indexed evento, uint256 raiz, uint32 folhas, bytes32 regra, address emissor);
    event PredicadoAceito(bytes32 indexed evento, uint256 tau, uint256 desafio, address verificador);

    error SomenteGovernanca();
    error EmissorNaoAutorizado();
    error EventoDeOutroEmissor();
    error RaizJaPublicada();
    error RaizInvalida();
    error EventoSemRaiz();
    error DesafioJaUsado();
    error ProvaInvalida();

    constructor(IVerificadorPredicado _verificador) {
        governanca = msg.sender;
        verificador = _verificador;
    }

    modifier somenteGovernanca() {
        if (msg.sender != governanca) revert SomenteGovernanca();
        _;
    }

    modifier somenteEmissor(bytes32 evento) {
        if (!emissores[msg.sender].ativo) revert EmissorNaoAutorizado();
        address dono = donoEvento[evento];
        if (dono == address(0)) donoEvento[evento] = msg.sender;
        else if (dono != msg.sender) revert EventoDeOutroEmissor();
        _;
    }

    // ------------------------------------------------------------- governança

    function registrarEmissor(address emissor, string calldata did) external somenteGovernanca {
        emissores[emissor] = Emissor(true, did);
        emit EmissorRegistrado(emissor, did, true);
    }

    function revogarEmissor(address emissor) external somenteGovernanca {
        emissores[emissor].ativo = false;
        emit EmissorRegistrado(emissor, emissores[emissor].did, false);
    }

    function transferirGovernanca(address nova) external somenteGovernanca {
        governanca = nova;
    }

    // ------------------------------------------------------------- emissor

    function registrarCredDef(bytes32 evento, bytes32 tipo, string calldata credDefId)
        external
        somenteEmissor(evento)
    {
        credDefs[evento][tipo] = credDefId;
        emit CredDefRegistrada(evento, tipo, credDefId);
    }

    /// Imutável: um evento tem uma única raiz.
    function publicarRaiz(bytes32 evento, uint256 raiz, uint32 folhas, bytes32 regra)
        external
        somenteEmissor(evento)
    {
        if (raizes[evento].raiz != 0) revert RaizJaPublicada();
        if (raiz == 0 || raiz >= R) revert RaizInvalida();
        raizes[evento] = Raiz(raiz, folhas, regra, msg.sender, uint64(block.number));
        emit RaizPublicada(evento, raiz, folhas, regra, msg.sender);
    }

    // ------------------------------------------------------------- consulta

    function credDef(bytes32 evento, bytes32 tipo) external view returns (string memory) {
        return credDefs[evento][tipo];
    }

    /// A credential definition foi registrada por um emissor ainda autorizado?
    function credDefValida(bytes32 evento, bytes32 tipo, string calldata credDefId) external view returns (bool) {
        address dono = donoEvento[evento];
        return dono != address(0) && emissores[dono].ativo
            && keccak256(bytes(credDefs[evento][tipo])) == keccak256(bytes(credDefId));
    }

    /// Confere Γ >= τ para a raiz publicada, sem efeitos colaterais.
    function verificarPredicado(
        bytes32 evento,
        uint256 tau,
        uint256 desafio,
        uint256[2] calldata a,
        uint256[2][2] calldata b,
        uint256[2] calldata c
    ) public view returns (bool) {
        Raiz storage r = raizes[evento];
        if (r.raiz == 0) revert EventoSemRaiz();
        if (!emissores[r.emissor].ativo) return false;
        if (tau >= R || desafio >= R) return false;
        return verificador.verifyProof(a, b, c, [r.raiz, tau, desafio]);
    }

    /// Versão com registro: o desafio só pode ser usado uma vez por verificador.
    function consumirPredicado(
        bytes32 evento,
        uint256 tau,
        uint256 desafio,
        uint256[2] calldata a,
        uint256[2][2] calldata b,
        uint256[2] calldata c
    ) external returns (bool) {
        bytes32 chave = keccak256(abi.encode(msg.sender, evento, desafio));
        if (desafioConsumido[chave]) revert DesafioJaUsado();
        if (!verificarPredicado(evento, tau, desafio, a, b, c)) revert ProvaInvalida();
        desafioConsumido[chave] = true;
        emit PredicadoAceito(evento, tau, desafio, msg.sender);
        return true;
    }
}
