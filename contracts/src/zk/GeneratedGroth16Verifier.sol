// GENERATED FILE -- DO NOT EDIT BY HAND.
// Provenance: exported by snarkjs (zKey.exportSolidityVerifier, groth16 template)
// from the dev zkey for Horkos Phase-4 ZK circuit spike variant B
// (Poseidon intent commitment; see contracts/test/fixtures/SPIKE-REPORT.md).
// DEV SETUP — NOT PRODUCTION CEREMONY: throwaway single-contributor setup
// (phase-1 = snarkjs test powersOfTau15_final.ptau fixture, locally phase-2
// contributed once, 2026-12-15). Never deploy to mainnet; production requires
// the multi-party ceremony gated in spec D10 (Phase 4.1).
// Circuit (private repo /Users/bharath/horkos-prover, local-only, never pushed):
//   circuits/compliance_b.circom sha256 6c182cd3d1c04fed81d8d1db791c2b3f240dabb4da9aefe87e6a8a91ec680f73
// Public signals (9, locked order): policyCommitment, allowlistRoot, intentHash,
// nullifier, spendStateBefore, spendStateAfter, nowTs, asset, nonce.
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
    uint256 constant deltax1 = 17877749511699579770087210768675007279272484796993771207570364420216837936117;
    uint256 constant deltax2 = 6775279966547174020824413400533481642181645835905020483610200263440616082791;
    uint256 constant deltay1 = 12406688475860236338082048426064364463935942340273607762109093037180326579377;
    uint256 constant deltay2 = 18555219604642510972969274431795047533722185676599769487504392181109017755767;

    
    uint256 constant IC0x = 7353468713629833273533952994551831214364742999499394869748830532499442745962;
    uint256 constant IC0y = 13034040420402471691986621280303683007633242572003249679395065825623919116013;
    
    uint256 constant IC1x = 10911556315939490746953180271230691617385996835984647463815202728328177725887;
    uint256 constant IC1y = 9094381910387838789817452639241097748491323869285583642388478552178497480707;
    
    uint256 constant IC2x = 20201735906278703166985075772013184784495052838779221142520047400342567546674;
    uint256 constant IC2y = 17281010991553149676672732282514316789256015542506304272297847676611144021981;
    
    uint256 constant IC3x = 20748987516962828539610098844469053150179220658852062315260996708275001106013;
    uint256 constant IC3y = 1261528941858687958718311253197212924175966118504552167764601788609213537039;
    
    uint256 constant IC4x = 7420160598756391380589332827826469175750597148091059874262246871410761033801;
    uint256 constant IC4y = 8504371769287352472115084308384410174463207643366854505181867447879940502719;
    
    uint256 constant IC5x = 20658147658864454684605334728393455966429179961584063058145645154622780005321;
    uint256 constant IC5y = 8866997046012083024740380481747212559400936274181695270405921792891304762206;
    
    uint256 constant IC6x = 19079723133710624425329229911775456909045990993717086852913754576713915416466;
    uint256 constant IC6y = 20527408213171754280127997927535780251892360962155769066547867502512131646110;
    
    uint256 constant IC7x = 3114516760760283035571330480899262167550116491413813089720075342555399382202;
    uint256 constant IC7y = 1470091229371211032535209400510397440388912596625570428086554644874808792225;
    
    uint256 constant IC8x = 5506129538097949674202344729115334750052403399882158218605141249656696330400;
    uint256 constant IC8y = 17607204771972942194688620190399221778278168050958988963573513062425691628306;
    
    uint256 constant IC9x = 1516209514987914833211947376949201896385678170482279941264430194063099622394;
    uint256 constant IC9y = 16737754242792109539318657330589676742551492176599646818425805328038924338600;
    
 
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
