/**
 * Example: build and sign a Beacon, then write a Beacon File.
 *
 * Run with:  npm run example:create
 *
 * In production BNL would fetch generationHash / height / blockHash /
 * blockTimestamp from its own node, read the hosts / ports / scheme from the node
 * configuration, and hold the transport private key in its own key store; the
 * SDK deliberately does none of that.
 */
import {
  beaconApiUrl,
  beaconP2pEndpoint,
  createBeaconPackage,
  createPrivateKeySigner,
  encodeBeaconFileJson,
} from '../dist/esm/index.js';

// TEST KEY - never use a real transport private key in a script like this.
const TRANSPORT_PRIVATE_KEY = '0F1E2D3C4B5A69788796A5B4C3D2E1F00F1E2D3C4B5A69788796A5B4C3D2E1F0';

const signer = createPrivateKeySigner(TRANSPORT_PRIVATE_KEY);

const payload = {
  generationHash: '57F7DA205008026C776CB6AED843393F04CD458E0AA2D9F1D5F31A402072B2D6',
  transportPublicKey: signer.getPublicKey(),
  mainPublicKey: '86B114EFDCF47C055EDB7AA319646CD9EC8FA83E49D52F211ABCC8D627F0CF71',
  height: 12345678n,
  blockHash: '6E9E8B2A1C4D5F70819293A4B5C6D7E8F90A1B2C3D4E5F60718293A4B5C6D7E8',
  blockTimestamp: 1234567890123n,
  p2pHost: 'node.example.com',
  apiHost: 'node.example.com',
  p2pPort: 7900,
  apiPort: 3000,
  apiScheme: 'http',
};

const beacon = await createBeaconPackage(payload, signer);

console.log('p2p        :', beaconP2pEndpoint(beacon.payload));
console.log('api        :', beaconApiUrl(beacon.payload));
console.log('payloadHex :', beacon.payloadHex);
console.log('payloadHash:', beacon.payloadHash);
console.log('signature  :', beacon.signature);
console.log();
console.log(encodeBeaconFileJson(beacon));
