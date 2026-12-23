#!/usr/bin/env python3
"""What CHANGE_NOTIFY reports, told in one line per fact.

`tests/docker_admin.rs` runs this against the image's `smbd` and against the decoy and compares
the two outputs. Usage: notify.py ADDRESS [USER PASSWORD SHARE]
"""

import struct
import sys
import time

from impacket.nmb import NetBIOSTimeout
from impacket.smb3structs import (SMB2_CANCEL, SMB2_CHANGE_NOTIFY, SMB2_CLOSE, SMB2_CREATE,
                                  SMB2_DIALECT_21, SMB2_SET_INFO, SMB2_WRITE, SMB2Close,
                                  SMB2Create, SMB2Create_Response, SMB2Packet, SMB2SetInfo,
                                  SMB2Write)
from impacket.smbconnection import SMBConnection

ADDRESS = sys.argv[1]
USER, PASSWORD, SHARE = (sys.argv[2:5] + ['honey', 'Winter2026!', 'public'])[:3]

PENDING = 0x103
# Access, dispositions and options.
EVERYTHING = 0x001F01FF
READ_ATTRIBUTES = 0x80
OPEN, CREATE, OPEN_IF, OVERWRITE_IF = 1, 2, 3, 5
DIRECTORY, NOT_DIRECTORY, DELETE_ON_CLOSE = 0x1, 0x40, 0x1000
# What a file manager asks of a directory it watches: no DELETE, which would refuse renames.
LIST = 0x100081
# How long a change may take to be reported before there is taken to be none.
QUIET = 0.7


class Client:
    def __init__(self):
        connection = SMBConnection(ADDRESS, ADDRESS, sess_port=445,
                                   preferredDialect=SMB2_DIALECT_21)
        connection.login(USER, PASSWORD)
        self.connection = connection
        self.smb = connection.getSMBServer()
        self.tree = self.smb.connectTree(SHARE)
        self.got = {}
        # Final responses in the order they arrived, by message id.
        self.arrived = []

    def send(self, command, data):
        packet = self.smb.SMB_PACKET()
        packet['Command'] = command
        packet['TreeID'] = self.tree
        packet['Data'] = data
        return self.smb.sendSMB(packet)

    def cancel(self, message_id):
        packet = self.smb.SMB_PACKET()
        packet['Command'] = SMB2_CANCEL
        packet['TreeID'] = self.tree
        packet['MessageID'] = message_id
        packet['Data'] = struct.pack('<HH', 4, 0)
        self.smb.sendSMB(packet)

    def receive(self, timeout):
        try:
            data = self.smb._NetBIOSSession.recv_packet(timeout)
        except NetBIOSTimeout:
            return False
        packet = SMB2Packet(data.get_trailer())
        if packet['Status'] != PENDING:
            self.got[packet['MessageID']] = packet
            self.arrived.append(packet['MessageID'])
        return True

    def wait(self, message_id, timeout=QUIET):
        """The final response to `message_id`, or None if it does not come."""
        end = time.time() + timeout
        while message_id not in self.got:
            left = end - time.time()
            if left <= 0 or not self.receive(left):
                return None
        return self.got.pop(message_id)

    def request(self, command, data):
        response = self.wait(self.send(command, data), 10)
        if response is None:
            raise RuntimeError('no response to command %d' % command)
        return response

    def create_body(self, name, access=EVERYTHING, disposition=OPEN, options=0, share=7):
        body = SMB2Create()
        body['SecurityFlags'] = 0
        body['RequestedOplockLevel'] = 0
        body['ImpersonationLevel'] = 2
        body['DesiredAccess'] = access
        body['FileAttributes'] = 0x80
        body['ShareAccess'] = share
        body['CreateDisposition'] = disposition
        body['CreateOptions'] = options
        body['NameLength'] = len(name) * 2
        body['Buffer'] = name.encode('utf-16le') if name else b'\x00'
        body['CreateContextsOffset'] = 0
        body['CreateContextsLength'] = 0
        return body

    def create(self, name, **kwargs):
        response = self.request(SMB2_CREATE, self.create_body(name, **kwargs))
        if response['Status']:
            raise RuntimeError('create %r: 0x%08x' % (name, response['Status']))
        return SMB2Create_Response(response['Data'])['FileID'].getData()

    def close(self, fid):
        body = SMB2Close()
        body['Flags'] = 0
        body['FileID'] = fid
        return self.request(SMB2_CLOSE, body)['Status']

    def touch(self, name, data=None):
        fid = self.create(name, disposition=OPEN_IF, options=NOT_DIRECTORY)
        if data:
            self.write(fid, data)
        self.close(fid)

    def mkdir(self, name):
        self.close(self.create(name, disposition=CREATE, options=DIRECTORY))

    def write(self, fid, data, offset=0):
        body = SMB2Write()
        body['Length'] = len(data)
        body['Offset'] = offset
        body['FileID'] = fid
        body['Buffer'] = data
        return self.request(SMB2_WRITE, body)['Status']

    def set_info(self, fid, info_class, data, info_type=1, additional=0):
        body = SMB2SetInfo()
        body['InfoType'] = info_type
        body['FileInfoClass'] = info_class
        body['BufferLength'] = len(data)
        body['AdditionalInformation'] = additional
        body['FileID'] = fid
        body['Buffer'] = data
        return self.request(SMB2_SET_INFO, body)['Status']

    def rename(self, name, to, directory=False):
        fid = self.create(name, options=DIRECTORY if directory else NOT_DIRECTORY)
        data = struct.pack('<B7x8xI', 0, len(to) * 2) + to.encode('utf-16le')
        status = self.set_info(fid, 10, data)
        self.close(fid)
        return status

    def delete(self, name, directory=False):
        fid = self.create(name, options=DIRECTORY if directory else NOT_DIRECTORY)
        status = self.set_info(fid, 13, b'\x01')
        self.close(fid)
        return status

    def notify(self, fid, completion_filter, tree=False, length=4096):
        body = struct.pack('<HHI16sII', 32, int(tree), length, fid, completion_filter, 0)
        return self.send(SMB2_CHANGE_NOTIFY, body)


def told(response):
    """A CHANGE_NOTIFY response as text; `sync` marks one without the asynchronous header."""
    if response is None:
        return 'pending'
    status, data = response['Status'], response['Data']
    how = '' if response['Flags'] & 2 else ' sync'
    if status:
        return '0x%08x%s' % (status, how)
    offset, length = struct.unpack_from('<HI', data, 2)
    records = data[offset - 64:offset - 64 + length] if length else b''
    out, at = [], 0
    while records:
        following, action, size = struct.unpack_from('<III', records, at)
        name = records[at + 12:at + 12 + size].decode('utf-16le')
        out.append('%d:%s' % (action, name))
        if not following:
            break
        at += following
    return '[%s]%s' % (' '.join(out), how)


class Watches:
    """One handle of the same directory per filter, each with a request outstanding."""

    def __init__(self, client, directory, filters, tree):
        self.client = client
        self.tree = tree
        self.watches = []
        for completion_filter in filters:
            fid = client.create(directory, access=LIST, options=DIRECTORY)
            watch = [fid, completion_filter, 0]
            watch[2] = client.notify(fid, completion_filter, tree)
            self.watches.append(watch)
        # The requests are known to the server once something sent after them is answered.
        client.close(client.create('', access=READ_ATTRIBUTES))

    def collect(self):
        """What each watch is told until nothing more comes: a request is sent after each answer."""
        answers = [[] for _ in self.watches]
        deadline = time.time() + QUIET
        while True:
            for i, watch in enumerate(self.watches):
                response = self.client.got.pop(watch[2], None)
                if response is not None:
                    answers[i].append(told(response))
                    watch[2] = self.client.notify(watch[0], watch[1], self.tree)
                    deadline = time.time() + QUIET
            left = deadline - time.time()
            if left <= 0 or not self.client.receive(left):
                if not any(w[2] in self.client.got for w in self.watches):
                    return answers

    def report(self):
        for watch, answers in zip(self.watches, self.collect()):
            if answers:
                print('  0x%03x %s' % (watch[1], ' '.join(answers)))

    def close(self):
        for watch in self.watches:
            self.client.close(watch[0])
            self.client.wait(watch[2])


def changes(watcher, actor):
    """Which filters report which operations, and as what: once for an entry of the watched
    directory itself, once for an entry one level below it with the tree watched."""
    bits = [1 << i for i in range(12)] + [0xFFF]

    def nothing(d):
        pass

    def with_file(d):
        actor.touch(d + '\\old.txt', b'0123456789')

    def with_directory(d):
        actor.mkdir(d + '\\sub')

    def with_both(d):
        with_file(d)
        with_directory(d)

    def with_nested(d):
        with_directory(d)
        actor.touch(d + '\\sub\\in.txt', b'0123456789')

    def with_two(d):
        actor.mkdir(d + '\\a')
        actor.mkdir(d + '\\b')
        actor.touch(d + '\\a\\old.txt', b'0123456789')

    def write(d, watches):
        fid = actor.create(d + '\\old.txt')
        actor.write(fid, b'abc')
        print(' before the close')
        watches.report()
        actor.close(fid)
        print(' after the close')

    def status(value):
        print(' status 0x%08x' % value)

    def overwrite(d, watches):
        actor.close(actor.create(d + '\\old.txt', disposition=OVERWRITE_IF))

    def read(d, watches):
        actor.close(actor.create(d + '\\old.txt', access=0x120089))

    def sized(info_class, size):
        def operation(d, watches):
            fid = actor.create(d + '\\old.txt')
            status(actor.set_info(fid, info_class, struct.pack('<Q', size)))
            actor.close(fid)
        return operation

    def set_basic(created, accessed, written, changed, attributes):
        def operation(d, watches):
            fid = actor.create(d + '\\old.txt')
            data = struct.pack('<QQQQII', created, accessed, written, changed, attributes, 0)
            status(actor.set_info(fid, 4, data))
            actor.close(fid)
        return operation

    def going(d, watches):
        actor.close(actor.create(d + '\\t.txt', disposition=CREATE, options=DELETE_ON_CLOSE))

    when = 132000000000000000
    # title, what is there before, the operation
    scenarios = [
        ('create a file', nothing, lambda d, w: actor.touch(d + '\\new.txt')),
        ('create a directory', nothing, lambda d, w: actor.mkdir(d + '\\sub')),
        ('write', with_file, write),
        ('overwrite', with_file, overwrite),
        ('open for reading and close', with_file, read),
        ('set the end of the file', with_file, sized(20, 3)),
        ('set the allocation size', with_file, sized(19, 0)),
        ('set attributes', with_file, set_basic(0, 0, 0, 0, 0x2)),
        ('set the creation time', with_file, set_basic(when, 0, 0, 0, 0)),
        ('set the last access time', with_file, set_basic(0, when, 0, 0, 0)),
        ('set the last write time', with_file, set_basic(0, 0, when, 0, 0)),
        ('set the change time', with_file, set_basic(0, 0, 0, when, 0)),
        ('rename a file', with_file,
         lambda d, w: status(actor.rename(d + '\\old.txt', d + '\\new.txt'))),
        ('rename a directory', with_directory,
         lambda d, w: status(actor.rename(d + '\\sub', d + '\\other', True))),
        ('move a file down', with_both,
         lambda d, w: status(actor.rename(d + '\\old.txt', d + '\\sub\\moved.txt'))),
        ('move a file up', with_nested,
         lambda d, w: status(actor.rename(d + '\\sub\\in.txt', d + '\\out.txt'))),
        ('move a file across', with_two,
         lambda d, w: status(actor.rename(d + '\\a\\old.txt', d + '\\b\\new.txt'))),
        ('delete a file', with_file, lambda d, w: status(actor.delete(d + '\\old.txt'))),
        ('delete a directory', with_directory,
         lambda d, w: status(actor.delete(d + '\\sub', True))),
        ('create a file that goes when closed', nothing, going),
    ]
    number = 0
    for title, prepare, operation in scenarios:
        for below, tree in ((False, False), (False, True), (True, True)):
            # With the tree watched, the entries of the directory itself once, for one title.
            if tree and not below and title != 'create a file':
                continue
            number += 1
            directory = 'n%02d' % number
            actor.mkdir(directory)
            where = directory
            if below:
                where = directory + '\\low'
                actor.mkdir(where)
            prepare(where)
            watches = Watches(watcher, directory, bits, tree)
            print('== %s%s%s' % (title, ' below' if below else '',
                                 ', the tree watched' if tree else ''))
            operation(where, watches)
            watches.report()
            watches.close()


def rules(watcher, actor):
    """The requests themselves."""
    everything = 0xFFF

    def watch(name, access=LIST):
        watcher.mkdir(name)
        return watcher.create(name, access=access, options=DIRECTORY)

    def sync():
        watcher.close(watcher.create('', access=READ_ATTRIBUTES))

    print('== a file')
    watcher.touch('r00.txt')
    fid = watcher.create('r00.txt')
    print(' ' + told(watcher.wait(watcher.notify(fid, everything))))
    watcher.close(fid)

    print('== a directory open for attributes only')
    fid = watch('r01', access=READ_ATTRIBUTES)
    print(' ' + told(watcher.wait(watcher.notify(fid, everything))))
    watcher.close(fid)

    for length in (0, 8, 0x10000, 0x10001, 0x800000, 0xFFFFFFFF):
        print('== output buffer of %d bytes' % length)
        fid = watch('r02-%x' % length)
        mid = watcher.notify(fid, everything, length=length)
        first = watcher.wait(mid)
        print(' asked: ' + told(first))
        if first is None:
            actor.touch('r02-%x\\a.txt' % length)
            print(' after a change: ' + told(watcher.wait(mid)))
            again = watcher.notify(fid, everything)
            print(' asked again: ' + told(watcher.wait(again)))
        watcher.close(fid)

    print('== an empty filter')
    fid = watch('r03')
    mid = watcher.notify(fid, 0)
    sync()
    actor.touch('r03\\a.txt')
    print(' ' + told(watcher.wait(mid)))
    watcher.close(fid)
    print(' after the close: ' + told(watcher.wait(mid)))

    print('== changes before the first request')
    fid = watch('r04')
    actor.touch('r04\\a.txt')
    mid = watcher.notify(fid, everything)
    print(' ' + told(watcher.wait(mid)))
    watcher.close(fid)
    print(' after the close: ' + told(watcher.wait(mid)))

    print('== changes between requests')
    fid = watch('r05')
    mid = watcher.notify(fid, 0x1)
    sync()
    actor.touch('r05\\a.txt')
    print(' first: ' + told(watcher.wait(mid)))
    actor.touch('r05\\b.txt')
    actor.touch('r05\\c.txt')
    actor.delete('r05\\b.txt')
    time.sleep(QUIET)
    print(' second: ' + told(watcher.wait(watcher.notify(fid, 0x1))))
    watcher.close(fid)

    print('== the first filter and the first tree flag stay')
    fid = watch('r06')
    watcher.mkdir('r06\\sub')
    mid = watcher.notify(fid, 0x1)
    sync()
    actor.touch('r06\\a.txt')
    print(' first: ' + told(watcher.wait(mid)))
    mid = watcher.notify(fid, 0x2, tree=True)
    sync()
    actor.mkdir('r06\\d')
    print(' a directory: ' + told(watcher.wait(mid)))
    actor.touch('r06\\sub\\below.txt')
    print(' a file below: ' + told(watcher.wait(mid)))
    actor.touch('r06\\b.txt')
    print(' a file: ' + told(watcher.wait(mid)))
    watcher.close(fid)

    print('== two requests at once')
    fid = watch('r07')
    first = watcher.notify(fid, 0x1)
    second = watcher.notify(fid, 0x1)
    sync()
    actor.touch('r07\\a.txt')
    print(' first: ' + told(watcher.wait(first)))
    print(' second: ' + told(watcher.wait(second)))
    actor.touch('r07\\b.txt')
    print(' second: ' + told(watcher.wait(second)))
    watcher.close(fid)

    print('== cancel')
    fid = watch('r08')
    mid = watcher.notify(fid, 0x1)
    sync()
    watcher.cancel(mid)
    print(' ' + told(watcher.wait(mid)))
    actor.touch('r08\\a.txt')
    time.sleep(QUIET)
    print(' then: ' + told(watcher.wait(watcher.notify(fid, 0x1))))
    watcher.close(fid)

    print('== close')
    fid = watch('r09')
    mid = watcher.notify(fid, 0x1)
    sync()
    watcher.close(fid)
    print(' ' + told(watcher.wait(mid)))
    print(' asked after it: ' + told(watcher.wait(watcher.notify(fid, 0x1))))

    print('== answers that do not fit')
    fid = watch('r10')
    mid = watcher.notify(fid, 0x1, length=40)
    sync()
    actor.touch('r10\\' + 'x' * 60)
    print(' ' + told(watcher.wait(mid)))
    mid = watcher.notify(fid, 0x1, length=40)
    print(' then: ' + told(watcher.wait(mid)))
    actor.touch('r10\\a')
    print(' a short name: ' + told(watcher.wait(mid)))
    watcher.close(fid)

    print('== a later request with more room than the first')
    fid = watch('r18')
    mid = watcher.notify(fid, 0x1, length=40)
    sync()
    actor.touch('r18\\a')
    print(' first: ' + told(watcher.wait(mid)))
    actor.touch('r18\\' + 'z' * 60)
    time.sleep(QUIET)
    print(' more room: ' + told(watcher.wait(watcher.notify(fid, 0x1, length=4096))))
    watcher.close(fid)

    print('== a later request with less room')
    fid = watch('r11')
    mid = watcher.notify(fid, 0x1)
    sync()
    actor.touch('r11\\a')
    print(' first: ' + told(watcher.wait(mid)))
    actor.touch('r11\\' + 'y' * 60)
    time.sleep(QUIET)
    print(' less room: ' + told(watcher.wait(watcher.notify(fid, 0x1, length=40))))
    watcher.close(fid)

    for count in (1001, 1002, 1100):
        print('== %d changes unread' % count)
        fid = watch('r12-%d' % count)
        mid = watcher.notify(fid, 0x1, length=0x10000)
        sync()
        actor.touch('r12-%d\\first' % count)
        watcher.wait(mid)
        for i in range(count):
            actor.touch('r12-%d\\%d' % (count, i))
        time.sleep(QUIET)
        answer = watcher.wait(watcher.notify(fid, 0x1, length=0x10000))
        text = told(answer)
        print(' %s' % (text if text.startswith('0x') else '%d records' % text.count(':')))
        mid = watcher.notify(fid, 0x1, length=0x10000)
        print(' then: ' + told(watcher.wait(mid)))
        actor.touch('r12-%d\\after' % count)
        print(' a change: ' + told(watcher.wait(mid)))
        watcher.close(fid)

    print('== the watched directory is deleted')
    fid = watch('r13')
    mid = watcher.notify(fid, everything)
    sync()
    other = actor.create('r13', options=DIRECTORY)
    print(' disposition: 0x%08x' % actor.set_info(other, 13, b'\x01'))
    print(' marked: ' + told(watcher.wait(mid)))
    actor.close(other)
    print(' closed by the other: ' + told(watcher.wait(mid)))
    print(' asked again: ' + told(watcher.wait(watcher.notify(fid, everything))))
    watcher.close(fid)

    print('== the watched directory is renamed')
    fid = watch('r14')
    mid = watcher.notify(fid, 0x3)
    sync()
    print(' rename: 0x%08x' % actor.rename('r14', 'r14-moved', True))
    print(' ' + told(watcher.wait(mid)))
    actor.touch('r14-moved\\a.txt')
    print(' then: ' + told(watcher.wait(mid)))
    watcher.close(fid)

    print('== the case of names')
    fid = watch('r15')
    watcher.mkdir('r15\\Sub')
    actor.touch('r15\\Sub\\MiXed.TXT')
    mid = watcher.notify(fid, 0x1, tree=True)
    sync()
    actor.delete('R15\\SUB\\mixed.txt')
    print(' ' + told(watcher.wait(mid)))
    watcher.close(fid)

    print('== the root')
    fid = watcher.create('', access=LIST, options=DIRECTORY)
    mid = watcher.notify(fid, 0x3, tree=True)
    sync()
    actor.mkdir('r16')
    print(' ' + told(watcher.wait(mid)))
    mid = watcher.notify(fid, 0x3, tree=True)
    actor.touch('r16\\a.txt')
    print(' ' + told(watcher.wait(mid)))
    watcher.close(fid)

    print('== own changes, in the order they arrive')
    fid = watch('r17')
    mid = watcher.notify(fid, 0x1)
    sync()
    del watcher.arrived[:]
    create = watcher.send(SMB2_CREATE,
                          watcher.create_body('r17\\a.txt', disposition=CREATE))
    response = watcher.wait(create, 10)
    print(' ' + told(watcher.wait(mid)))
    print(' order: ' + ' '.join('notify' if m == mid else 'create'
                                for m in watcher.arrived))
    watcher.close(SMB2Create_Response(response['Data'])['FileID'].getData())


def main():
    watcher, actor = Client(), Client()
    changes(watcher, actor)
    rules(watcher, actor)
    # The same connection watching and changing.
    print('== own changes to a file')
    watcher.mkdir('own')
    watches = Watches(watcher, 'own', [0x1, 0xFFF], False)
    watcher.touch('own\\a.txt', b'x')
    watches.report()
    watches.close()


if __name__ == '__main__':
    main()
