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

contract TaxResidentEncryptedTinGroth16Verifier {
    // Scalar field size
    uint256 constant r    = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
    // Base field size
    uint256 constant q   = 21888242871839275222246405745257275088696311157297823662689037894645226208583;

    // Verification Key data
    uint256 constant alphax  = 5379214054430123063677815981260232619357695553916212520908657489747409459515;
    uint256 constant alphay  = 12530299581163656253680598956412015538778815907644715399990111955402869595196;
    uint256 constant betax1  = 3665549024521095640569338415981174103813815525241705435088209646963604895104;
    uint256 constant betax2  = 17232616141516435473324587067296714936159236848687154423725012393394034151738;
    uint256 constant betay1  = 4890730454826739120479885423224151970027625975060057106373120891262193152662;
    uint256 constant betay2  = 19772535527345842753227576144476883131150032706000223067739853600737011908315;
    uint256 constant gammax1 = 11559732032986387107991004021392285783925812861821192530917403151452391805634;
    uint256 constant gammax2 = 10857046999023057135944570762232829481370756359578518086990519993285655852781;
    uint256 constant gammay1 = 4082367875863433681332203403145435568316851327593401208105741076214120093531;
    uint256 constant gammay2 = 8495653923123431417604973247489272438418190587263600148770280649306958101930;
    uint256 constant deltax1 = 3556755322183125109394488782760465027593745996635962412035629402825882941764;
    uint256 constant deltax2 = 14685827734618240866753586715175342063887239758996414677951078489412716660925;
    uint256 constant deltay1 = 19901567018649644216313149607863922091615121186542250979161318963137851929137;
    uint256 constant deltay2 = 10530239128545204959781484612163447433795316996331540927576392273494008838420;

    
    uint256 constant IC0x = 3512289647072383874784082680300917625208565110879606758329392943480848916784;
    uint256 constant IC0y = 21648666217688018735831468084258471322585372631468694160414034796007563282700;
    
    uint256 constant IC1x = 14461983557068588647600625281035572477161319295145442785714261559051362243528;
    uint256 constant IC1y = 11436116530334008762489522599495291342531917964083375516138085931636483065049;
    
    uint256 constant IC2x = 3193867371001878038589790192124639139472650904925520271803180274551420696159;
    uint256 constant IC2y = 21765742854254431490496648367179965231747078381926947855524744191316874399605;
    
    uint256 constant IC3x = 945716166098904480163734088305123669180821695862529025703811481990420171546;
    uint256 constant IC3y = 16448416824035964586034737872494362035272275302733694644682841819733144488187;
    
    uint256 constant IC4x = 7887886303570344009739586467778781073053038653817787332423639100377214026165;
    uint256 constant IC4y = 10729514931826519508640472621547224882823233197873721226788189715424814724728;
    
    uint256 constant IC5x = 11465481984476943104947591278316587391851812861753773989253790247505083851087;
    uint256 constant IC5y = 17509765801519871335733509939643224798889273528843820627836931764576188995441;
    
    uint256 constant IC6x = 2661130672799787503584530923553783534000162286858273807842930318167048574050;
    uint256 constant IC6y = 686932966203960642788507900289187078912518560798448326427398073902884664079;
    
    uint256 constant IC7x = 8362415447341481933084315497150997935435044232866608192395957896610142435826;
    uint256 constant IC7y = 18033799812571065491126289922973008530396337899295749831338579788589616664957;
    
    uint256 constant IC8x = 19870051892501738875789258440027093411802276887927491550518502495836890746186;
    uint256 constant IC8y = 17018797545087195269887264513094600360222213164503170015063045241568804778687;
    
    uint256 constant IC9x = 10239676428033341907899212134456647375653304599908960696241984026389292792814;
    uint256 constant IC9y = 11129555733479250310876694400027240589054952747324235041037856089551557196740;
    
    uint256 constant IC10x = 14538185387286006398101735755524323857574255515190707315420536233909388884450;
    uint256 constant IC10y = 18348737200914241439168485370535937595001131963689917137096880835207302568466;
    
    uint256 constant IC11x = 12899425770726072364417255873038569841642561788047930420954818852145598616343;
    uint256 constant IC11y = 10937686774367544733358430046500598254157386522953580375229983350215725801907;
    
 
    // Memory data
    uint16 constant pVk = 0;
    uint16 constant pPairing = 128;

    uint16 constant pLastMem = 896;

    function verifyProof(uint[2] calldata _pA, uint[2][2] calldata _pB, uint[2] calldata _pC, uint[11] calldata _pubSignals) public view returns (bool) {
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
                
                g1_mulAccC(_pVk, IC10x, IC10y, calldataload(add(pubSignals, 288)))
                
                g1_mulAccC(_pVk, IC11x, IC11y, calldataload(add(pubSignals, 320)))
                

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
            
            checkField(calldataload(add(_pubSignals, 320)))
            

            // Validate all evaluations
            let isValid := checkPairing(_pA, _pB, _pC, _pubSignals, pMem)

            mstore(0, isValid)
             return(0, 0x20)
         }
     }
 }
