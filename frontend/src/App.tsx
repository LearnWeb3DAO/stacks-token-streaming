import React from 'react';
import StreamTransfer from './components/StreamTransfer';
import './App.css';

function App() {
  return (
    <div className="min-h-screen bg-gray-100 py-12 px-4">
      <div className="max-w-4xl mx-auto">
        <header className="text-center mb-12">
          <h1 className="text-4xl font-bold text-gray-900 mb-2">
            Stacks Token Streaming
          </h1>
          <p className="text-gray-600">
            Transfer your payment streams to other addresses
          </p>
        </header>

        <StreamTransfer
          contractAddress="ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM"
          contractName="stream"
          network="testnet"
        />

        <footer className="text-center mt-12 text-gray-500 text-sm">
          <p>Built with Stacks.js and Clarity Smart Contracts</p>
        </footer>
      </div>
    </div>
  );
}

export default App;