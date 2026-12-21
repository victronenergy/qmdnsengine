/*
 * The MIT License (MIT)
 *
 * Copyright (c) 2017 Nathan Osman
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to
 * deal in the Software without restriction, including without limitation the
 * rights to use, copy, modify, merge, publish, distribute, sublicense, and/or
 * sell copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
 * FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS
 * IN THE SOFTWARE.
 */

#include <QtGlobal>

#include <algorithm>

#ifdef Q_OS_UNIX
#  include <cerrno>
#  include <cstring>
#  include <sys/socket.h>
#endif

#include <QHostAddress>
#include <QNetworkInterface>

#include <dns.h>
#include <mdns.h>
#include <message.h>
#include <query.h>
#include <server.h>
#include "server_p.h"

using namespace QMdnsEngine;

static const char TAG[] = "[MDNSSV]";

static bool hasAddress(const QNetworkInterface &networkInterface, QAbstractSocket::NetworkLayerProtocol protocol)
{
    const auto entries = networkInterface.addressEntries();
    return std::any_of(entries.begin(), entries.end(), [protocol](const QNetworkAddressEntry &entry) {
        return entry.ip().protocol() == protocol;
    });
}

static void sendToGroup(QUdpSocket &socket, const QNetworkInterface &networkInterface,
                        const QByteArray &packet, const QHostAddress &group)
{
    socket.setMulticastInterface(networkInterface);
    socket.writeDatagram(packet, group, MdnsPort);
}

ServerPrivate::ServerPrivate(Server *server)
    : QObject(server),
      q(server)
{
    connect(&timer, &QTimer::timeout, this, &ServerPrivate::onTimeout);
    connect(&ipv4Socket, &QUdpSocket::readyRead, this, &ServerPrivate::onReadyRead);
    connect(&ipv6Socket, &QUdpSocket::readyRead, this, &ServerPrivate::onReadyRead);
    connect(&ipv4QuerySocket, &QUdpSocket::readyRead, this, &ServerPrivate::onReadyRead);
    connect(&ipv6QuerySocket, &QUdpSocket::readyRead, this, &ServerPrivate::onReadyRead);

    timer.setInterval(60 * 1000);
    timer.setSingleShot(true);
    onTimeout();
}

bool ServerPrivate::bindSocket(QUdpSocket &socket, const QHostAddress &address)
{
    // Exit early if the socket is already bound
    if (socket.state() == QAbstractSocket::BoundState) {
        return true;
    }

    // I cannot find the correct combination of flags that allows the socket
    // to bind properly on Linux, so on that platform, we must manually create
    // the socket and initialize the QUdpSocket with it

#ifdef Q_OS_UNIX
    if (!socket.bind(address, MdnsPort, QAbstractSocket::ShareAddress)) {
        int arg = 1;
        if (setsockopt(socket.socketDescriptor(), SOL_SOCKET, SO_REUSEADDR,
                reinterpret_cast<char*>(&arg), sizeof(int))) {
            emit q->error(strerror(errno));
            return false;
        }
#endif
        if (!socket.bind(address, MdnsPort, QAbstractSocket::ReuseAddressHint)) {
            emit q->error(socket.errorString());
            return false;
        }
#ifdef Q_OS_UNIX
    }
#endif

    return true;
}

void ServerPrivate::onTimeout()
{
    // A timer is used to run a set of operations once per minute; first, the
    // two sockets are bound - if this fails, another attempt is made once per
    // timeout; secondly, all network interfaces are enumerated; if the
    // interface supports multicast, the socket will join the mDNS multicast
    // groups

    bool ipv4Bound = bindSocket(ipv4Socket, QHostAddress::AnyIPv4);
    bool ipv6Bound = bindSocket(ipv6Socket, QHostAddress::AnyIPv6);

    // Queries also go out from a port of their own, asking for a unicast
    // answer. That answer reaches us also where incoming multicast is blocked.
    if (ipv4QuerySocket.state() != QAbstractSocket::BoundState) {
        ipv4QuerySocket.bind(QHostAddress::AnyIPv4);
    }
    if (ipv6QuerySocket.state() != QAbstractSocket::BoundState) {
        ipv6QuerySocket.bind(QHostAddress::AnyIPv6);
    }

    if (ipv4Bound || ipv6Bound) {
        const auto interfaces = QNetworkInterface::allInterfaces();
        for (const QNetworkInterface &networkInterface : interfaces) {
            if (networkInterface.flags() & QNetworkInterface::CanMulticast) {
                if (ipv4Bound) {
                    ipv4Socket.joinMulticastGroup(MdnsIpv4Address, networkInterface);
                }
                if (ipv6Bound) {
                    ipv6Socket.joinMulticastGroup(MdnsIpv6Address, networkInterface);
                }
            }
        }
    }

    timer.start();
}

void ServerPrivate::onReadyRead()
{
    QUdpSocket *socket = qobject_cast<QUdpSocket*>(sender());
    if (!socket) {
        return;
    }

    processPendingDatagrams(socket);
}

void ServerPrivate::processPendingDatagrams(QUdpSocket *socket)
{
    // Do not let a continuous stream of multicast traffic monopolize the event
    // loop. If more packets remain, continue processing them in a later turn.
    static constexpr int maxDatagramsPerBatch = 64;

    for (int i = 0; i < maxDatagramsPerBatch; ++i) {
        const qint64 pendingSize = socket->pendingDatagramSize();
        if (pendingSize < 0) {
            resetSocketAfterReadError(socket);
            return;
        }

        QByteArray packet;
        packet.resize(pendingSize);
        QHostAddress address;
        quint16 port = 0;
        const qint64 bytesRead = socket->readDatagram(packet.data(), packet.size(), &address, &port);
        if (bytesRead < 0) {
            resetSocketAfterReadError(socket);
            return;
        }
        packet.resize(bytesRead);

#if DEBUG_MDNSSCANNER_MESSAGES_DEBUG > 1
		qDebug() << TAG << __PRETTY_FUNCTION__ << "From " << address << ":" << port << "| Data read" << packet.size() << "bytes.";
#endif

        Message message;
        if (fromPacket(packet, message)) {
            message.setAddress(address);
            message.setPort(port);
            emit q->messageReceived(message);
        }

        if (!socket->hasPendingDatagrams()) {
            return;
        }
    }

    QTimer::singleShot(0, this, [this, socket]() {
        if (socket->state() == QAbstractSocket::BoundState && socket->hasPendingDatagrams()) {
            processPendingDatagrams(socket);
        }
    });
}

void ServerPrivate::resetSocketAfterReadError(QUdpSocket *socket)
{
    emit q->error(socket->errorString());
    socket->close();

    // onTimeout() will bind the socket and rejoin the multicast groups. Use a
    // short delay so a persistent platform socket error cannot become another
    // tight retry loop.
    QTimer::singleShot(1000, this, &ServerPrivate::onTimeout);
}

Server::Server(QObject *parent)
    : AbstractServer(parent),
      d(new ServerPrivate(this))
{
}

void Server::sendMessage(const Message &message)
{
    QByteArray packet;
    toPacket(message, packet);
    if (message.address().protocol() == QAbstractSocket::IPv4Protocol) {
        d->ipv4Socket.writeDatagram(packet, message.address(), message.port());
    } else {
        d->ipv6Socket.writeDatagram(packet, message.address(), message.port());
    }
}

void Server::sendMessageToAll(const Message &message)
{
    QByteArray packet;
    toPacket(message, packet);

    QByteArray unicastQueryPacket;
    if (!message.isResponse()) {
        Message unicastQuery;
        unicastQuery.setTransactionId(message.transactionId());
        const auto queries = message.queries();
        for (Query query : queries) {
            query.setUnicastResponse(true);
            unicastQuery.addQuery(query);
        }
        toPacket(unicastQuery, unicastQueryPacket);
    }

    // Send on each interface: without one, the OS sends multicast only on its
    // default interface, and a device on another link never sees the message
    const auto interfaces = QNetworkInterface::allInterfaces();
    for (const QNetworkInterface &networkInterface : interfaces) {
        const auto flags = networkInterface.flags();
        if (!(flags & QNetworkInterface::IsUp) || !(flags & QNetworkInterface::CanMulticast) ||
                (flags & QNetworkInterface::IsLoopBack)) {
            continue;
        }
        if (hasAddress(networkInterface, QAbstractSocket::IPv4Protocol)) {
            sendToGroup(d->ipv4Socket, networkInterface, packet, MdnsIpv4Address);
            if (!unicastQueryPacket.isEmpty()) {
                sendToGroup(d->ipv4QuerySocket, networkInterface, unicastQueryPacket, MdnsIpv4Address);
            }
        }
        if (hasAddress(networkInterface, QAbstractSocket::IPv6Protocol)) {
            sendToGroup(d->ipv6Socket, networkInterface, packet, MdnsIpv6Address);
            if (!unicastQueryPacket.isEmpty()) {
                sendToGroup(d->ipv6QuerySocket, networkInterface, unicastQueryPacket, MdnsIpv6Address);
            }
        }
#if DEBUG_MDNSSCANNER_MESSAGES_DEBUG > 1
        qDebug() << TAG << __FUNCTION__ << "| Transaction ID" << message.transactionId() << "| Interface" << networkInterface.humanReadableName();
#endif
    }
}
