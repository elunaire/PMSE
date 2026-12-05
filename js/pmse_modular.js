/////////////////////////////////////////////////////////////////////////////
//      Pretty Modular Symetric Encryption (PMSE)   - Blocksnet.net        //
//      Author : Etienne Lemaire                                           //
//      Revision : 12/2026 (corrections, cf. CHANGELOG ci-dessous)          //
//      1st version published here: https://doi.org/10.48550/arXiv.1905.08150
/////////////////////////////////////////////////////////////////////////////
//
// CHANGELOG 12/2026 (NON compatible avec les messages chiffrés par la version 10/2023)
//  - Priorité des opérateurs : "x0&0x03==0" valait toujours 0 -> la
//    complémentation partielle n'était jamais appliquée. Corrigé : ((x0&3)==0).
//  - b_cst : "1 + (p&0xC0)>>6" donnait 0..3 -> corrigé en 1..4.
//  - Le sel n'était qu'affiché dans l'en-tête, et l'état (Yn, xt) était
//    « oublié » en quelques octets : au-delà, le flux de clé ne dépendait plus
//    de l'IV. Ajout d'un registre persistant K (32 bits) où sont absorbés l'IV
//    et le sel, réinjecté dans Yn et mis à jour à chaque octet, puis
//    PMSE_WARMUP tours à vide.
//  - Suppression de la réinitialisation sur xt==0, qui chiffrait l'octet courant
//    avec une valeur ne dépendant que de l'IV (public).
//  - Arithmétique 32 bits non signée explicite (Math.imul, >>>) : résultat
//    identique quel que soit la longueur du message, et portable vers le C.
//  - Le checksum est calculé sur le texte clair dans les deux sens (avant, le
//    chiffrement le calculait sur l'octet permuté : il ne correspondait jamais
//    à celui du déchiffrement).
//  - Variables globales implicites supprimées ; générateur factorisé.
//
// ATTENTION : le checksum n'est PAS un code d'authentification (MAC). Il ne
// protège pas contre une modification volontaire du message chiffré.
//
// Paramètres :
//  msg_tmp          : chaîne à chiffrer / déchiffrer
//  mdp1, mdp2       : mots de passe (non vides)
//  iv               : chaîne d'au moins 6 caractères, à changer à chaque message
//  salt             : chaîne pseudo-aléatoire
//  modul_algo_param : 1 caractère (8 bits) modulant l'algorithme

var PMSE_WARMUP = 64; // tours à vide après initialisation

/* Initialisation de l'état du générateur (commune chiffrement / déchiffrement) */
function PMSE_init(mdp1, mdp2, iv, salt, modul_algo_param) {
	if (!mdp1.length || !mdp2.length) throw new Error("PMSE : mots de passe vides");
	if (iv.length < 6) throw new Error("PMSE : IV de moins de 6 caractères");
	var p = modul_algo_param.charCodeAt(0) & 0xFF;
	var s = {
		permute:   p & 0x03,
		pol_order: (p & 0x0C) >> 2,
		div_Yn_1:  (p & 0x30) >> 4,
		b_cst:     1 + ((p & 0xC0) >> 6),
		x0: iv.charCodeAt(0) & 0xFF, x1: iv.charCodeAt(1) & 0xFF,
		x2: iv.charCodeAt(2) & 0xFF, x3: iv.charCodeAt(3) & 0xFF,
		xt: iv.charCodeAt(4) & 0xFF, Yn: iv.charCodeAt(5) & 0xFF,
		K: 0x811C9DC5, n: 0, mdp1: mdp1, mdp2: mdp2
	};
	// absorption de tout l'IV puis du sel dans Yn et xt
	var mix = iv + salt, k, c;
	for (k = 0; k < mix.length; k++) {
		c = mix.charCodeAt(k) & 0xFF;
		s.K = Math.imul(s.K ^ c, 0x01000193) >>> 0; // multiplication type FNV
		s.xt = (s.xt + c + (s.K >>> 24)) & 0xFF;
	}
	for (k = 0; k < PMSE_WARMUP; k++) PMSE_next(s);
	return s;
}

/* Bloc 1 : un octet pseudo-aléatoire */
function PMSE_next(s) {
	var n = s.n++;
	var t = (s.pol_order % 2 == 0)
		? Math.imul(Math.imul(s.x2, n), n) + Math.imul(Math.imul(s.b_cst, s.x1), n) // ordre 2
		: Math.imul(s.x2, n) + s.b_cst * s.x1;                                      // ordre 1
	s.Yn = (((t + s.Yn) >>> 0) >>> s.div_Yn_1) + s.K >>> 0;

	s.x0 = ((s.Yn >>> 24) ^ (s.Yn >>> 16) ^ (s.Yn >>> 8) ^ s.Yn) & 0xFF; // ~CRC8 de Yn
	s.x1 = s.mdp1.charCodeAt(n % s.mdp1.length) & 0xFF;
	s.x2 = s.mdp2.charCodeAt((s.x0 + n) % s.mdp2.length) & 0xFF;
	s.x3 = ((s.Yn >>> 3) + (s.xt << 1)) & 0xFF;
	s.xt = (s.x0 ^ s.x1 ^ s.x2 ^ s.x3) & 0xFF;
	s.K = Math.imul(s.K ^ s.xt, 0x01000193) >>> 0; // bijectif : K ne converge pas
	s.pol_order = s.x3;
	return s.xt;
}

/* Permutations de bits (involutions : la même fonction sert à l'aller et au retour) */
function PMSE_permute(v, permute) {
	switch (permute) {
		case 0: return ((v & 0xF0) >> 4) | ((v & 0x0F) << 4);        // quartets
		case 1: return ((v & 0xCC) >> 2) | ((v & 0x33) << 2);        // paires de bits
		case 2: return ((v & 0xC0) >> 6) | ((v & 0x03) << 6) | (v & 0x3C); // 2 MSB <-> 2 LSB
		default: return ((v & 0x30) >> 2) | ((v & 0x0C) << 2) | (v & 0xC3); // bits centraux
	}
}

/* Complémentation partielle (involution) */
var PMSE_NOT_MASK = [0xC0, 0x30, 0x0C, 0x03];

/* Checksum (non cryptographique) mis à jour sur l'octet en clair */
function PMSE_cksum(ck, st, i, m) {
	var k = i % 4;
	ck[k] = ((((st.sum * st.sum) >>> 0) >>> (m & 0x07)) + (ck[k] ^ m)) >>> 0;
	ck[0] = (ck[0] ^ ((m & 0x81) << (i % 24))) >>> 0;
	ck[1] = (ck[1] ^ ((m & 0x42) << (m % 24))) >>> 0;
	ck[2] = (ck[2] ^ ((m & 0x24) << ((i + m) % 24))) >>> 0;
	ck[3] = (ck[3] ^ ((m & 0x18) << ((m & 0x1F) % 24))) >>> 0;
	st.sum = (ck[0] + ck[1] + ck[2] + ck[3]) >>> 0;
}

function PMSE_cksum_str(ck) {
	return "Hx" + ck.map(function (v) { return ("0000000" + v.toString(16)).slice(-8); }).join("");
}

function PMSE_show_cksum(str) {
	if (typeof document !== "undefined" && document.getElementById("p_checksum"))
		document.getElementById("p_checksum").value = str;
}

/* PMSE encryption function : Base 16 encoding version */
function PMSE_enc_hex(msg_tmp, mdp1, mdp2, iv, salt, modul_algo_param) {
	var s = PMSE_init(mdp1, mdp2, iv, salt, modul_algo_param);
	var out = ["*enc_=" + salt], ck = [0, 0, 0, 0], st = { sum: 0 };
	for (var i = 0; i < msg_tmp.length; i++) {
		var xt = PMSE_next(s);
		var m = msg_tmp.charCodeAt(i) & 0xFF;
		PMSE_cksum(ck, st, i, m);
		// Bloc 2 : déconstruction
		var v = PMSE_permute(m, s.permute) ^ PMSE_NOT_MASK[s.x0 & 0x03];
		// Bloc 3 : XOR
		var c = (v ^ xt) & 0xFF;
		out.push((c < 0x10 ? "0" : "") + c.toString(16));
	}
	PMSE_show_cksum(PMSE_cksum_str(ck));
	return out.join("");
}

/* PMSE decryption function : Base 16 encoding version */
function PMSE_dec_hex(msg_tmp, mdp1, mdp2, iv, salt, modul_algo_param) {
	var s = PMSE_init(mdp1, mdp2, iv, salt, modul_algo_param);
	var h = msg_tmp.indexOf("*enc_=");
	if (h >= 0) msg_tmp = msg_tmp.slice(h + 6 + salt.length);
	var out = [], ck = [0, 0, 0, 0], st = { sum: 0 };
	for (var i = 0; i < (msg_tmp.length >> 1); i++) {
		var xt = PMSE_next(s);
		var c = parseInt(msg_tmp.slice(2 * i, 2 * i + 2), 16);
		// Bloc 2 : XOR, Bloc 3 : reconstruction (ordre inverse)
		var v = (c ^ xt) ^ PMSE_NOT_MASK[s.x0 & 0x03];
		var m = PMSE_permute(v, s.permute);
		PMSE_cksum(ck, st, i, m);
		out.push(String.fromCharCode(m));
	}
	PMSE_show_cksum(PMSE_cksum_str(ck));
	return out.join("");
}

if (typeof module !== "undefined") module.exports = { PMSE_enc_hex: PMSE_enc_hex, PMSE_dec_hex: PMSE_dec_hex };
