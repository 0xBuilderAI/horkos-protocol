// GENERATED FILE -- DO NOT EDIT BY HAND.
// Provenance: exported by snarkjs (zKey.exportSolidityVerifier, groth16 template)
// from the dev zkey for Horkos Phase-5 ZK circuit C (swap-scope extension of
// Phase-4 variant B; Poseidon intent commitment unchanged).
// DEV SETUP — NOT PRODUCTION CEREMONY: throwaway single-contributor setup
// (phase-1 = snarkjs test powersOfTau15_final.ptau fixture, locally phase-2
// contributed once, 2026-12-15; private-repo scripts/setup-c.mjs). Never
// deploy to mainnet; production requires the multi-party ceremony gated in
// spec D10 (Phase 4.1).
// Circuit (private repo /Users/bharath/horkos-prover, local-only, never pushed):
//   circuits/compliance_c.circom sha256 0c7ccad5e00fe272b700373e20e513cf724bb52bac37b72a155c3c2d990eb3a7
// Public signals (9, locked order): policyCommitment, allowlistRoot, intentHash,
// nullifier, spendStateBefore, spendStateAfter, nowTs, asset, nonce.
// Swap scope (amount derived in-circuit): 0x38ed1739/0x5c11d795/0x18cbafe5
// amount=ABI word1 (tokenIn==asset), 0x7ff36ab5 amount=value; target=router
// (allowlist subject); `to` recipient and amountOutMin floor are NOT checked
// in-circuit (SwapGuard/SlippageFloor enforce onchain). See
// contracts/test/fixtures/zk-test-vector-swap.json.
// The contract body below is verbatim snarkjs output (contract Groth16Verifier);
// only this provenance header was prepended.

// SPDX-License-Identifier: GPL-3.0
/*
    Copyright 2021 0KIMS association.

    This file is generated with [snarkJS](https://github.com/iden3/snarkjs).

    snarkJS is a free software: you can redistribute it and/or modify it
    under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    snarkJS is distributed in the hope that it will be useful, but WITHOUT
    ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
    or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public
    License for more details.

    You should have received a copy of the GNU General Public License
    along with snarkJS. If not, see <https://www.gnu.org/licenses/>.
*/

pragma solidity >=0.7.0 <0.9.0;

contract Groth16Verifier {
    // Scalar field size
    uint256 constant r    = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
    // Base field size
    uint256 constant q   = 21888242871839275222246405745257275088696311157297823662689037894645226208583;

    // Verification Key data
    uint256 constant alphax  = 6244961780046620888039345106890105326735326490660670538171427260567041582118;
    uint256 constant alphay  = 9345530074574832515777964177156498988936486542424817298013748219694852051085;
    uint256 constant betax1  = 2818280727920019509567344333433040640814847647252965574434688845111015589444;
    uint256 constant betax2  = 2491450868879707184707638923318620824043077264425678122529022119991361101584;
    uint256 constant betay1  = 5029766152948309994503689842780415913659475358303615599223648363828913323263;
    uint256 constant betay2  = 2351008111262281888427337816453804537041498010110846693783231450896493019270;
    uint256 constant gammax1 = 11559732032986387107991004021392285783925812861821192530917403151452391805634;
    uint256 constant gammax2 = 10857046999023057135944570762232829481370756359578518086990519993285655852781;
    uint256 constant gammay1 = 4082367875863433681332203403145435568316851327593401208105741076214120093531;
    uint256 constant gammay2 = 8495653923123431417604973247489272438418190587263600148770280649306958101930;
    uint256 constant deltax1 = 7699191006660345694723034840699698071031089751753169632830208979381127334995;
    uint256 constant deltax2 = 21701794283169007628229071361749842843160897699394864497899409008872868487139;
    uint256 constant deltay1 = 16843420521622673232891169321679979689400477616406717093031262182274370634236;
    uint256 constant deltay2 = 3530323601393775499623620700708336814678699226270881236750851003340203528872;

    
    uint256 constant IC0x = 18917515648973484525276002846049944074164282564352258524266451645965886096853;
    uint256 constant IC0y = 20594313257121782466287065324783332115149660465752835067764718792958419268819;
    
    uint256 constant IC1x = 17304539821780665625788706068994358272900789429749323524205686266528361982969;
    uint256 constant IC1y = 16801434252433151477317205405308445940610395404098235894524247137884982674212;
    
    uint256 constant IC2x = 6035797420484224703374569414089017975876501899819520407679158068089858753603;
    uint256 constant IC2y = 8698449977895279535057013206446110747920416379055751624264143804008100243788;
    
    uint256 constant IC3x = 4194594271710164295269157286471219505450409425214158647920728139805447036749;
    uint256 constant IC3y = 18053479765789521039480349873479846420732614124819697942192465413936141130580;
    
    uint256 constant IC4x = 10013331750370355918558869431170360386360772736460578517616310325550808137453;
    uint256 constant IC4y = 6142671045463212232345702690449640756299920558098312063933795504996597101904;
    
    uint256 constant IC5x = 2459733215351316565225821866872641976828856790235028414259434649516732695413;
    uint256 constant IC5y = 5133922438768521739076517569912328400417276527661809790618821929103392792770;
    
    uint256 constant IC6x = 17263423112479790250241757005852488455542306372943289252117910162201812404507;
    uint256 constant IC6y = 12325613566116461691362595992636812120667367580719093483959975787295937995087;
    
    uint256 constant IC7x = 15533063968091046985953479870873831569766301192818068622796048704754048698519;
    uint256 constant IC7y = 6002046132467296549452722366971266282111016051317125923086140538451085451464;
    
    uint256 constant IC8x = 21700290089635767129147756830323884703693820061931609271096846761892498299146;
    uint256 constant IC8y = 5187355364403739182691982389039091183594986054624522513087928769076604592646;
    
    uint256 constant IC9x = 7147573803223252178690662779519705081355825313623912489183427548007271778162;
    uint256 constant IC9y = 14162414779258528475465718537030466764338041110396930500218317466372759058550;
    
 
    // Memory data
    uint16 constant pVk = 0;
    uint16 constant pPairing = 128;

    uint16 constant pLastMem = 896;

    function verifyProof(uint[2] calldata _pA, uint[2][2] calldata _pB, uint[2] calldata _pC, uint[9] calldata _pubSignals) public view returns (bool) {
        assembly {
            function checkField(v) {
                if iszero(lt(v, r)) {
                    mstore(0, 0)
                    return(0, 0x20)
                }
            }
            
            // G1 function to multiply a G1 value(x,y) to value in an address
            function g1_mulAccC(pR, x, y, s) {
                let success
                let mIn := mload(0x40)
                mstore(mIn, x)
                mstore(add(mIn, 32), y)
                mstore(add(mIn, 64), s)

                success := staticcall(sub(gas(), 2000), 7, mIn, 96, mIn, 64)

                if iszero(success) {
                    mstore(0, 0)
                    return(0, 0x20)
                }

                mstore(add(mIn, 64), mload(pR))
                mstore(add(mIn, 96), mload(add(pR, 32)))

                success := staticcall(sub(gas(), 2000), 6, mIn, 128, pR, 64)

                if iszero(success) {
                    mstore(0, 0)
                    return(0, 0x20)
                }
            }

            function checkPairing(pA, pB, pC, pubSignals, pMem) -> isOk {
                let _pPairing := add(pMem, pPairing)
                let _pVk := add(pMem, pVk)

                mstore(_pVk, IC0x)
                mstore(add(_pVk, 32), IC0y)

                // Compute the linear combination vk_x
                
                g1_mulAccC(_pVk, IC1x, IC1y, calldataload(add(pubSignals, 0)))
                
                g1_mulAccC(_pVk, IC2x, IC2y, calldataload(add(pubSignals, 32)))
                
                g1_mulAccC(_pVk, IC3x, IC3y, calldataload(add(pubSignals, 64)))
                
                g1_mulAccC(_pVk, IC4x, IC4y, calldataload(add(pubSignals, 96)))
                
                g1_mulAccC(_pVk, IC5x, IC5y, calldataload(add(pubSignals, 128)))
                
                g1_mulAccC(_pVk, IC6x, IC6y, calldataload(add(pubSignals, 160)))
                
                g1_mulAccC(_pVk, IC7x, IC7y, calldataload(add(pubSignals, 192)))
                
                g1_mulAccC(_pVk, IC8x, IC8y, calldataload(add(pubSignals, 224)))
                
                g1_mulAccC(_pVk, IC9x, IC9y, calldataload(add(pubSignals, 256)))
                

                // -A
                mstore(_pPairing, calldataload(pA))
                mstore(add(_pPairing, 32), mod(sub(q, calldataload(add(pA, 32))), q))

                // B
                mstore(add(_pPairing, 64), calldataload(pB))
                mstore(add(_pPairing, 96), calldataload(add(pB, 32)))
                mstore(add(_pPairing, 128), calldataload(add(pB, 64)))
                mstore(add(_pPairing, 160), calldataload(add(pB, 96)))

                // alpha1
                mstore(add(_pPairing, 192), alphax)
                mstore(add(_pPairing, 224), alphay)

                // beta2
                mstore(add(_pPairing, 256), betax1)
                mstore(add(_pPairing, 288), betax2)
                mstore(add(_pPairing, 320), betay1)
                mstore(add(_pPairing, 352), betay2)

                // vk_x
                mstore(add(_pPairing, 384), mload(add(pMem, pVk)))
                mstore(add(_pPairing, 416), mload(add(pMem, add(pVk, 32))))


                // gamma2
                mstore(add(_pPairing, 448), gammax1)
                mstore(add(_pPairing, 480), gammax2)
                mstore(add(_pPairing, 512), gammay1)
                mstore(add(_pPairing, 544), gammay2)

                // C
                mstore(add(_pPairing, 576), calldataload(pC))
                mstore(add(_pPairing, 608), calldataload(add(pC, 32)))

                // delta2
                mstore(add(_pPairing, 640), deltax1)
                mstore(add(_pPairing, 672), deltax2)
                mstore(add(_pPairing, 704), deltay1)
                mstore(add(_pPairing, 736), deltay2)


                let success := staticcall(sub(gas(), 2000), 8, _pPairing, 768, _pPairing, 0x20)

                isOk := and(success, mload(_pPairing))
            }

            let pMem := mload(0x40)
            mstore(0x40, add(pMem, pLastMem))

            // Validate that all evaluations ∈ F
            
            checkField(calldataload(add(_pubSignals, 0)))
            
            checkField(calldataload(add(_pubSignals, 32)))
            
            checkField(calldataload(add(_pubSignals, 64)))
            
            checkField(calldataload(add(_pubSignals, 96)))
            
            checkField(calldataload(add(_pubSignals, 128)))
            
            checkField(calldataload(add(_pubSignals, 160)))
            
            checkField(calldataload(add(_pubSignals, 192)))
            
            checkField(calldataload(add(_pubSignals, 224)))
            
            checkField(calldataload(add(_pubSignals, 256)))
            
            checkField(calldataload(add(_pubSignals, 288)))
            

            // Validate all evaluations
            let isValid := checkPairing(_pA, _pB, _pC, _pubSignals, pMem)

            mstore(0, isValid)
             return(0, 0x20)
         }
     }
 }
