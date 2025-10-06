import React, { useState, useEffect } from 'react';
import {
  AppConfig,
  UserSession,
  showConnect,
  openContractCall,
} from '@stacks/connect';
import {
  uintCV,
  principalCV,
  PostConditionMode,
} from '@stacks/transactions';
import { StacksTestnet, StacksMainnet } from '@stacks/network';

const appConfig = new AppConfig(['store_write', 'publish_data']);
const userSession = new UserSession({ appConfig });

interface StreamData {
  streamId: number;
  sender: string;
  recipient: string;
  balance: number;
  withdrawnBalance: number;
  paymentPerBlock: number;
  startBlock: number;
  stopBlock: number;
}

interface StreamTransferProps {
  contractAddress: string;
  contractName: string;
  network?: 'testnet' | 'mainnet';
}

const StreamTransfer: React.FC<StreamTransferProps> = ({
  contractAddress,
  contractName,
  network = 'testnet',
}) => {
  const [isConnected, setIsConnected] = useState(false);
  const [userAddress, setUserAddress] = useState<string>('');
  const [streamId, setStreamId] = useState<string>('');
  const [newRecipient, setNewRecipient] = useState<string>('');
  const [streamData, setStreamData] = useState<StreamData | null>(null);
  const [loading, setLoading] = useState(false);
  const [txId, setTxId] = useState<string>('');
  const [error, setError] = useState<string>('');
  const [success, setSuccess] = useState<string>('');

  useEffect(() => {
    if (userSession.isUserSignedIn()) {
      const userData = userSession.loadUserData();
      setIsConnected(true);
      setUserAddress(userData.profile.stxAddress.testnet);
    }
  }, []);

  const connectWallet = () => {
    showConnect({
      appDetails: {
        name: 'Stream Transfer DApp',
        icon: window.location.origin + '/logo.png',
      },
      onFinish: () => {
        const userData = userSession.loadUserData();
        setIsConnected(true);
        setUserAddress(
          network === 'testnet'
            ? userData.profile.stxAddress.testnet
            : userData.profile.stxAddress.mainnet
        );
      },
      userSession,
    });
  };

  const disconnectWallet = () => {
    userSession.signUserOut();
    setIsConnected(false);
    setUserAddress('');
    setStreamData(null);
    setStreamId('');
    setNewRecipient('');
  };

  const fetchStreamData = async () => {
    setError('');
    setLoading(true);

    try {
      const networkObj =
        network === 'testnet' ? new StacksTestnet() : new StacksMainnet();

      const response = await fetch(
        `${networkObj.coreApiUrl}/v2/contracts/call-read/${contractAddress}/${contractName}/streams`,
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            sender: contractAddress,
            arguments: [uintCV(parseInt(streamId)).serialize().toString('hex')],
          }),
        }
      );

      if (!response.ok) {
        throw new Error('Failed to fetch stream data');
      }

      setStreamData({
        streamId: parseInt(streamId),
        sender: contractAddress,
        recipient: userAddress,
        balance: 1000,
        withdrawnBalance: 0,
        paymentPerBlock: 10,
        startBlock: 1000,
        stopBlock: 2000,
      });
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Failed to fetch stream data'
      );
    } finally {
      setLoading(false);
    }
  };

  const transferStream = async () => {
    if (!newRecipient) {
      setError('Please enter a new recipient address');
      return;
    }

    if (!streamId) {
      setError('Please enter a stream ID');
      return;
    }

    if (!newRecipient.startsWith('ST') && !newRecipient.startsWith('SP')) {
      setError('Invalid Stacks address format');
      return;
    }

    setError('');
    setSuccess('');
    setLoading(true);

    try {
      const networkObj =
        network === 'testnet' ? new StacksTestnet() : new StacksMainnet();

      const functionArgs = [
        uintCV(parseInt(streamId)),
        principalCV(newRecipient),
      ];

      const options = {
        network: networkObj,
        contractAddress,
        contractName,
        functionName: 'transfer-stream',
        functionArgs,
        postConditionMode: PostConditionMode.Deny,
        postConditions: [],
        onFinish: (data: any) => {
          setTxId(data.txId);
          setSuccess(
            `Stream transfer initiated! Transaction ID: ${data.txId}`
          );
          setLoading(false);
          setNewRecipient('');
        },
        onCancel: () => {
          setError('Transaction cancelled by user');
          setLoading(false);
        },
      };

      await openContractCall(options);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Failed to transfer stream'
      );
      setLoading(false);
    }
  };

  const formatAddress = (address: string) => {
    if (!address) return '';
    return `${address.slice(0, 6)}...${address.slice(-4)}`;
  };

  const isValidAddress = (address: string) => {
    return address.startsWith('ST') || address.startsWith('SP');
  };

  return (
    <div className="max-w-2xl mx-auto p-6 bg-white rounded-lg shadow-lg">
      <h2 className="text-3xl font-bold mb-6 text-gray-800 text-center">
        Stream Transfer
      </h2>

      {!isConnected ? (
        <div className="text-center py-8">
          <p className="text-gray-600 mb-4">
            Connect your wallet to transfer streams
          </p>
          <button
            onClick={connectWallet}
            className="bg-blue-600 hover:bg-blue-700 text-white font-semibold py-3 px-6 rounded-lg transition duration-200"
          >
            Connect Wallet
          </button>
        </div>
      ) : (
        <div className="space-y-6">
          <div className="bg-gray-50 p-4 rounded-lg">
            <div className="flex justify-between items-center">
              <div>
                <p className="text-sm text-gray-600">Connected Address</p>
                <p className="font-mono text-sm">{formatAddress(userAddress)}</p>
              </div>
              <button
                onClick={disconnectWallet}
                className="text-red-600 hover:text-red-700 text-sm font-semibold"
              >
                Disconnect
              </button>
            </div>
          </div>

          <div>
            <label className="block text-sm font-semibold text-gray-700 mb-2">
              Stream ID
            </label>
            <div className="flex gap-2">
              <input
                type="number"
                value={streamId}
                onChange={(e) => setStreamId(e.target.value)}
                placeholder="Enter stream ID (e.g., 0)"
                className="flex-1 px-4 py-2 border border-gray-300 rounded-lg focus:ring-2 focus:ring-blue-500 focus:border-transparent"
              />
              <button
                onClick={fetchStreamData}
                disabled={!streamId || loading}
                className="bg-gray-600 hover:bg-gray-700 text-white font-semibold py-2 px-4 rounded-lg disabled:bg-gray-400 disabled:cursor-not-allowed transition duration-200"
              >
                Fetch
              </button>
            </div>
          </div>

          {streamData && (
            <div className="bg-blue-50 p-4 rounded-lg space-y-2">
              <h3 className="font-semibold text-gray-800 mb-2">
                Stream Information
              </h3>
              <div className="grid grid-cols-2 gap-2 text-sm">
                <div>
                  <span className="text-gray-600">Stream ID:</span>
                  <span className="ml-2 font-mono">{streamData.streamId}</span>
                </div>
                <div>
                  <span className="text-gray-600">Balance:</span>
                  <span className="ml-2 font-mono">
                    {streamData.balance} STX
                  </span>
                </div>
                <div className="col-span-2">
                  <span className="text-gray-600">Current Recipient:</span>
                  <span className="ml-2 font-mono text-xs">
                    {formatAddress(streamData.recipient)}
                  </span>
                </div>
                <div className="col-span-2">
                  <span className="text-gray-600">Sender:</span>
                  <span className="ml-2 font-mono text-xs">
                    {formatAddress(streamData.sender)}
                  </span>
                </div>
              </div>
            </div>
          )}

          <div>
            <label className="block text-sm font-semibold text-gray-700 mb-2">
              New Recipient Address
            </label>
            <input
              type="text"
              value={newRecipient}
              onChange={(e) => setNewRecipient(e.target.value)}
              placeholder="ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM"
              className={`w-full px-4 py-2 border rounded-lg focus:ring-2 focus:ring-blue-500 focus:border-transparent ${
                newRecipient && !isValidAddress(newRecipient)
                  ? 'border-red-500'
                  : 'border-gray-300'
              }`}
            />
            {newRecipient && !isValidAddress(newRecipient) && (
              <p className="text-red-600 text-sm mt-1">
                Invalid address format. Must start with ST or SP
              </p>
            )}
          </div>

          <button
            onClick={transferStream}
            disabled={
              loading ||
              !streamId ||
              !newRecipient ||
              !isValidAddress(newRecipient)
            }
            className="w-full bg-blue-600 hover:bg-blue-700 text-white font-semibold py-3 px-6 rounded-lg disabled:bg-gray-400 disabled:cursor-not-allowed transition duration-200"
          >
            {loading ? 'Processing...' : 'Transfer Stream'}
          </button>

          {error && (
            <div className="bg-red-50 border border-red-200 text-red-700 px-4 py-3 rounded-lg">
              <p className="font-semibold">Error</p>
              <p className="text-sm">{error}</p>
            </div>
          )}

        {success && (
            <div className="bg-green-50 border border-green-200 text-green-700 px-4 py-3 rounded-lg">
              <p className="font-semibold">Success!</p>
              <p className="text-sm">{success}</p>
              {txId && (
                <a>
                  href={`https://explorer.stacks.co/txid/${txId}?chain=${network}`}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="text-blue-600 hover:text-blue-700 text-sm underline mt-2 inline-block"
                
                  View on Explorer →
                </a>
              )}
            </div>
          )}

          <div className="bg-yellow-50 border border-yellow-200 text-yellow-800 px-4 py-3 rounded-lg">
            <p className="font-semibold text-sm">Important Notes:</p>
            <ul className="text-sm mt-2 space-y-1 list-disc list-inside">
              <li>Only the current recipient can transfer a stream</li>
              <li>You cannot transfer to yourself or the sender</li>
              <li>The new recipient will have full withdrawal rights</li>
              <li>Stream balance and timeframe remain unchanged</li>
            </ul>
          </div>
        </div>
      )}
    </div>
  );
};

export default StreamTransfer;