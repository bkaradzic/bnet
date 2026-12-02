/*
 * Copyright 2010-2026 Branimir Karadzic. All rights reserved.
 * License: https://github.com/bkaradzic/bnet/blob/master/LICENSE
 */

#ifndef BNET_H_HEADER_GUARD
#define BNET_H_HEADER_GUARD

#include <stdint.h> // uint32_t
#include <stdlib.h> // NULL

#define BNET_HANDLE(_name) struct _name { uint16_t idx; }

namespace bx { struct AllocatorI; }

namespace bnet
{
	BNET_HANDLE(Handle);

	constexpr Handle   kInvalidHandle      = { UINT16_MAX }; //!< Invalid handle.
	constexpr uint16_t kMaxMessageSize     = UINT16_MAX;     //!< Message size limit.
	constexpr uint16_t kMaxDatagramSize    = 1472;           //!< Datagram size limit, Ethernet MTU less IPv4 and UDP headers.
	constexpr uint16_t kDatagramHeaderSize = 7;              //!< `MessageId::Datagram` header size: id, IPv4 address, and port.
	constexpr uint16_t kCertHashSize       = 32;             //!< Certificate hash size, SHA-256 of its DER data.
	constexpr uint32_t kMaxIdentityPemSize = 4096;           //!< `bnet::createIdentity` certificate and key PEM data size limit.

	/// Message id, first byte of message received by `bnet::recv`.
	struct MessageId
	{
		enum Enum
		{
			Notify = 1,         //!< All messages sent before `bnet::notify` call are sent: user data (uint64_t).
			IncomingConnection, //!< Connection accepted: listen handle (uint16_t), IPv4 address (uint32_t), and port (uint16_t).
			LostConnection,     //!< Connection lost: `DisconnectReason::Enum` (uint8_t).
			ListenFailed,       //!< Listen failed.
			ConnectFailed,      //!< Connect failed.
			RawData,            //!< Raw data received.
			Datagram,           //!< Datagram received: IPv4 address (uint32_t), port (uint16_t), and data.

			UserDefined = 8     //!< First user defined message id.
		};
	};

	/// Reason why connection was lost.
	struct DisconnectReason
	{
		enum Enum
		{
			None,             //!< No reason, it's not reported.
			HostClosed,       //!< Remote host closed connection.
			RecvFailed,       //!< Receive failed.
			SendFailed,       //!< Send failed.
			InvalidMessageId, //!< Received message id below `MessageId::UserDefined`.
		};
	};

	/// Returned by `bnet::alloc` or `bnet::recv` call.
	struct Message
	{
		uint8_t* data;   //!< Message data.
		uint16_t size;   //!< Message size.
		Handle   handle; //!< Connection handle.
	};

	typedef Message IncomingMessage;
	typedef Message OutgoingMessage;

	/// Returns is handle is valid.
	inline bool isValid(Handle _handle) { return kInvalidHandle.idx != _handle.idx; }

	/// Initialize networking. Functions can be called from any thread after it.
	///
	/// @param _maxConnections Maximum concurrent outgoing connections.
	/// @param _maxListenSockets Maximum number of listen ports.
	/// @param _certs SSL certificates.
	/// @param _allocator Custom allocator.
	///
	void init(uint16_t _maxConnections, uint16_t _maxListenSockets = 0, const char* _certs[] = NULL, bx::AllocatorI* _allocator = NULL);

	/// Shutdown networking.
	void shutdown();

	/// Start listen for incoming connections.
	///
	/// @param _ip IPv4 address.
	/// @param _port Port.
	/// @param _raw Non-structured messages. When this is `false` bnet
	///   frames messages.
	/// @param _cert Certificate used to accept TLS/SSL connections. Either
	///   inline PEM data, or path to PEM file. When set `_key` must be set too.
	/// @param _key Private key matching `_cert`. Either inline PEM data, or
	///   path to PEM file.
	/// @param _peerCert Ask clients for their certificates (mutual TLS). Any is taken, and
	///   none: who it's from is told by its hash, `bnet::getPeerCertHash`.
	///
	/// @returns Handle to connection object.
	///
	Handle listen(uint32_t _ip, uint16_t _port, bool _raw = false, const char* _cert = NULL, const char* _key = NULL, bool _peerCert = false);

	/// Stop listening for incoming connections.
	///
	/// @param _handle Handle to connection object.
	///
	void stop(Handle _handle);

	/// Connect to remote host.
	///
	/// @param _ip IPv4 address.
	/// @param _port Port.
	/// @param _raw Non-structured messages. When this is `false` bnet
	///   frames messages.
	/// @param _secure Create TLS/SSL connection.
	/// @param _hostname Host name used for TLS Server Name Indication (SNI).
	///   Ignored when `_secure` is `false`.
	/// @param _cert Certificate presented when server asks for one (mutual TLS). Either inline
	///   PEM data, or path to PEM file. When set `_key` must be set too. Ignored when `_secure`
	///   is `false`.
	/// @param _key Private key matching `_cert`. Either inline PEM data, or path to PEM file.
	///
	/// @returns Handle to connection object.
	///
	/// @remarks Server's certificate isn't verified: who it is is told by its hash,
	///   `bnet::getPeerCertHash`, once something has come from it.
	///
	Handle connect(uint32_t _ip, uint16_t _port, bool _raw = false, bool _secure = false, const char* _hostname = NULL, const char* _cert = NULL, const char* _key = NULL);

	/// Connect to remote host by name.
	///
	/// @param _host Host name or IPv4 string. When `_secure` is set the host
	///   name is also used for TLS Server Name Indication (SNI).
	/// @param _port Port.
	/// @param _raw Non-structured messages. When this is `false` bnet
	///   frames messages.
	/// @param _secure Create TLS/SSL connection.
	///
	/// @returns Handle to connection object.
	///
	Handle connect(const char* _host, uint16_t _port, bool _raw = false, bool _secure = false);

	/// Start listen for connections on local socket, from processes of the same user on the
	/// same machine. Socket file at `_path` is created, and removed when listening stops; one
	/// left by a process that ended is replaced. Listening fails when another process listens
	/// at `_path` already, `bnet::recv` returns `MessageId::ListenFailed`; telling that apart
	/// connects to it, the one that listens sees a connection that ends at once.
	///
	/// @param _path Socket file path. It must fit `sockaddr_un::sun_path` (about 100 bytes),
	///   and should be in directory only the user can access.
	/// @param _raw Non-structured messages. When this is `false` bnet
	///   frames messages.
	///
	/// @returns Handle to connection object.
	///
	/// @remarks Windows 10 version 1803 or later. On Linux and macOS processes of other users
	///   are refused, on Windows socket file's directory decides who can connect.
	///
	Handle listenLocal(const char* _path, bool _raw = false);

	/// Connect to local socket.
	///
	/// @param _path Socket file path, the one passed to `bnet::listenLocal`.
	/// @param _raw Non-structured messages. When this is `false` bnet
	///   frames messages.
	///
	/// @returns Handle to connection object. `bnet::recv` returns `MessageId::ConnectFailed`
	///   when nobody listens at `_path`.
	///
	Handle connectLocal(const char* _path, bool _raw = false);

	/// Open datagram (UDP) socket. Received datagrams are returned by `bnet::recv` as
	/// `MessageId::Datagram` messages with socket's handle, sender's address and port in
	/// front of their data (`bnet::kDatagramHeaderSize` bytes). Datagrams larger than
	/// `bnet::kMaxDatagramSize` are dropped.
	///
	/// @param _ip IPv4 address of interface to bind to, 0 for any. With `_group` it's interface
	///   group is joined on, and multicast is sent from; any is every interface that's up (one
	///   that comes up later too, it's looked for every few seconds), multicast sent from each.
	/// @param _port Port, 0 picks free one.
	/// @param _group IPv4 multicast group to join (224.0.0.0 to 239.255.255.255), 0 for none.
	///   Socket is bound to any address then (group's datagrams are addressed to group, not to
	///   interface), and its port can be shared with other sockets and processes in group.
	///   Multicast sent through it doesn't leave local network (TTL 1), and comes back to
	///   machine's own group members.
	///
	/// @returns Handle to socket, closed with `bnet::stop`. `bnet::recv` returns
	///   `MessageId::ListenFailed` when it can't be opened.
	///
	Handle listenDatagram(uint32_t _ip, uint16_t _port, uint32_t _group = 0);

	/// Send datagram.
	///
	/// @param _handle Handle to socket, from `bnet::listenDatagram`.
	/// @param _ip Destination IPv4 address, multicast group address, or 255.255.255.255 for
	///   broadcast.
	/// @param _port Destination port.
	/// @param _data Data.
	/// @param _size Data size, at most `bnet::kMaxDatagramSize`.
	///
	/// @returns True when datagram was handed to network, there's no guarantee it arrives.
	///
	bool sendDatagram(Handle _handle, uint32_t _ip, uint16_t _port, const void* _data, uint16_t _size);

	/// Disconnect from remote host.
	///
	/// @param _handle Handle to connection object.
	/// @param _finish Send all pending messages before closing
	///   connection.
	///
	void disconnect(Handle _handle, bool _finish = false);

	/// Get hash of certificate TLS connection's other end presented: server's, or client's
	/// when server asked for it.
	///
	/// @param _handle Handle to connection object.
	/// @param[out] _outHash `bnet::kCertHashSize` bytes, SHA-256 of certificate's DER data.
	///
	/// @returns False when connection isn't TLS, its handshake isn't done (server's is with
	///   `MessageId::IncomingConnection`, client's when first message comes), or other end
	///   presented no certificate.
	///
	bool getPeerCertHash(Handle _handle, uint8_t* _outHash);

	/// Create TLS identity: P-256 EC key, and self-signed certificate for it. They're taken by
	///   `bnet::listen` and `bnet::connect` as inline PEM data.
	///
	/// @param[out] _outCert Certificate, NUL terminated PEM data.
	/// @param _certSize `_outCert` size, `bnet::kMaxIdentityPemSize` fits.
	/// @param[out] _outKey Private key, NUL terminated PEM data.
	/// @param _keySize `_outKey` size, `bnet::kMaxIdentityPemSize` fits.
	/// @param _subject Certificate's subject and issuer, distinguished name ("CN=name").
	///
	/// @returns True when created.
	///
	bool createIdentity(char* _outCert, uint32_t _certSize, char* _outKey, uint32_t _keySize, const char* _subject);

	/// Get certificate's hash, the one `bnet::getPeerCertHash` gives for it.
	///
	/// @param _cert Certificate, inline PEM data.
	/// @param[out] _outHash `bnet::kCertHashSize` bytes, SHA-256 of certificate's DER data.
	///
	/// @returns False when `_cert` isn't certificate.
	///
	bool getCertHash(const char* _cert, uint8_t* _outHash);

	/// Notify sender when all prior messages are sent.
	void notify(Handle _handle, uint64_t _userData = 0);

	/// Allocate outgoing message.
	///
	/// @param _handle Handle to connection object.
	/// @param _size Message size.
	///
	/// @returns Outgoing message object.
	///
	OutgoingMessage* alloc(Handle _handle, uint16_t _size);

	/// Send message.
	///
	/// @param Message object allocated with `bnet::alloc` call.
	///
	void send(OutgoingMessage* _msg);

	/// Process receive.
	///
	/// @returns Incoming message object. Must be released by calling `bnet::release`.
	///
	IncomingMessage* recv();

	/// Release incoming message.
	///
	/// @param Message returned by `bnet::recv` call.
	///
	void release(IncomingMessage* _msg);

	/// Wait until connection, or listen socket, has something for `bnet::recv`, or until
	/// `bnet::wake` is called, or `_msecs` passed.
	///
	/// @param _msecs Milliseconds to wait at most, negative waits until there's something.
	///
	void wait(int32_t _msecs = -1);

	/// Wake `bnet::wait`, from any thread.
	void wake();

	/// Convert name to IP address.
	///
	/// @param _addr Name or IPv4 string.
	///
	/// @returns IPv4 address.
	///
	uint32_t toIpv4(const char* _addr = "");

} // namespace bnet

#endif // BNET_H_HEADER_GUARD
