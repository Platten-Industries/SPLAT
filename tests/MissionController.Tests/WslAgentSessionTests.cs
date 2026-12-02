using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using MissionController.Infrastructure.Linux;
using Xunit;

namespace MissionController.Tests;

/// <summary>
/// Protocol 3's handshake on its own, against stand-ins on loopback: what each side proves, what a proof is
/// bound to, and that nothing but a nonce goes to anything that cannot prove it holds the token.
/// </summary>
public sealed class WslAgentSessionTests
{
    private const string Token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    private const string Request = """{"type":"HEALTH_CHECK"}""";
    private const string ExitFrame = """{"type":"EXIT","exitCode":0}""";

    /// <summary>
    /// The same inputs and outputs are asserted in the daemon's auth.rs, so the bridge and the daemon cannot
    /// drift apart while each agrees with itself. Computed independently with Python's hmac module.
    /// </summary>
    [Fact]
    public void TheProofs_MatchTheVectorTheDaemonIsTestedAgainst()
    {
        byte[] key = Encoding.UTF8.GetBytes(Token);
        byte[] clientNonce = Convert.FromHexString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        byte[] serverNonce = Convert.FromHexString("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f");
        byte[] request = Encoding.UTF8.GetBytes(Request);

        Assert.Equal(
            "57da611290bf494cd6affa36923f2b270e23f16edecd7c1d282e6d372e2401aa",
            WslAgentSession.Hex(WslAgentSession.DaemonProof(key, clientNonce, serverNonce)));
        Assert.Equal(
            "15fae54dafdba98ce1c339ee592fbf5e7f33d9fd6918bf7200d261152fb022b0",
            WslAgentSession.Hex(WslAgentSession.RequestProof(key, clientNonce, serverNonce, 0, request)));
        Assert.Equal(
            "643abae3ebf72ca4a6d64b90eabcc7393e36d9d070bb6c0f5056024d689096f7",
            WslAgentSession.Hex(WslAgentSession.RequestProof(key, clientNonce, serverNonce, 1, request)));

        // The other direction, since 2026-09-23: the handshake proof under the frames label, and a frame
        // proven for its first and second place. Asserted by auth.rs against the same values.
        byte[] frame = Encoding.UTF8.GetBytes(ExitFrame);
        Assert.Equal(
            "ee051d496408055f44fbde8e44d68848e95824b7b23a90a639a05f82464a0645",
            WslAgentSession.Hex(WslAgentSession.DaemonProof(key, clientNonce, serverNonce, provesFrames: true)));
        Assert.Equal(
            "8193583d08f2580a89ccc3b0ed8dbf8d2a162f650d4fc53a7f14f6d9e842a87d",
            WslAgentSession.Hex(WslAgentSession.FrameProof(key, clientNonce, serverNonce, 0, frame)));
        Assert.Equal(
            "91a2aa399c8285d46ac1a69e6bc686b08823dabfadd0b08ac50ffe9431c9f49c",
            WslAgentSession.Hex(WslAgentSession.FrameProof(key, clientNonce, serverNonce, 1, frame)));
    }

    /// <summary>
    /// A CHALLENGE captured from the daemon on another connection is a valid proof - of that connection.
    /// Replayed here it proves nothing, because this connection's nonce is new, and nothing follows the HELLO.
    /// The same goes for a CHALLENGE whose proof was made for other terms than it states: one that claims
    /// proven frames under the plain label, or one whose frames claim was stripped off after it was proven
    /// under the frames label. Either would let a relay quietly downgrade the connection, so either is refused.
    /// </summary>
    [Fact]
    public async Task AProofThatDoesNotBindToThisConnectionAndItsTerms_DoesNotOpenIt()
    {
        byte[] key = Encoding.UTF8.GetBytes(Token);
        byte[] someoneElsesNonce = RandomNumberGenerator.GetBytes(WslAgentSession.ProofBytes);
        byte[] serverNonce = RandomNumberGenerator.GetBytes(WslAgentSession.ProofBytes);
        string captured = StandInAgent.Challenge(serverNonce, WslAgentSession.DaemonProof(key, someoneElsesNonce, serverNonce));

        var (failure, sent) = await HandshakeAgainstAsync(_ => captured);

        Assert.IsType<WslAgentHandshakeException>(failure);
        Assert.Single(StandInAgent.Frames(sent));

        // Claims proven frames, proven as plain: the claim was added by someone without the token.
        (failure, sent) = await HandshakeAgainstAsync(nonce =>
            StandInAgent.Challenge(serverNonce, WslAgentSession.DaemonProof(key, nonce, serverNonce, provesFrames: false), framesProven: true));
        Assert.IsType<WslAgentHandshakeException>(failure);
        Assert.Single(StandInAgent.Frames(sent));

        // Proven as agreeing to prove frames, with the agreement stripped off: the downgrade a relay
        // would attempt, and the reason the agreement is bound into the proof rather than stated beside it.
        (failure, sent) = await HandshakeAgainstAsync(nonce =>
            StandInAgent.Challenge(serverNonce, WslAgentSession.DaemonProof(key, nonce, serverNonce, provesFrames: true), framesProven: false));
        Assert.IsType<WslAgentHandshakeException>(failure);
        Assert.Single(StandInAgent.Frames(sent));

        // Honestly proven as plain: what the real daemon answers once a relay deletes proveFrames from the
        // HELLO. The proof holds, so only refusing an unproven session keeps the relay from writing the
        // LEASE and EXIT frames - reproduced end to end against WslLeasedExecutor on 2026-10-15.
        (failure, sent) = await HandshakeAgainstAsync(nonce =>
            StandInAgent.Challenge(serverNonce, WslAgentSession.DaemonProof(key, nonce, serverNonce, provesFrames: false), framesProven: false));
        Assert.IsType<WslAgentHandshakeException>(failure);
        Assert.Single(StandInAgent.Frames(sent));
    }

    /// <summary>An older daemon answers a HELLO as a request it does not know; the bridge reports that in its words.</summary>
    [Fact]
    public async Task AnOlderDaemonsRefusal_IsReportedInItsOwnWords()
    {
        var (failure, _) = await HandshakeAgainstAsync(_ =>
            """{"type":"STDERR","data":"AmberTheory refused the request: missing or invalid authToken."}""");

        var refused = Assert.IsType<WslAgentHandshakeException>(failure);
        Assert.Contains("missing or invalid authToken", refused.Message);
        Assert.Contains("older than this bridge", refused.Message);
    }

    /// <summary>
    /// Whatever sits on the daemon's port can send a line it never ends. A StreamReader grew with it without
    /// limit; the bridge now abandons the connection at the daemon's own frame cap, having sent only the HELLO.
    /// </summary>
    [Fact]
    public async Task AFrameWithoutAnEnd_IsAbandonedAtTheCap_NotBufferedForever()
    {
        string endless = new string('x', WslAgentSession.MaxFrameBytes * 2);

        var (failure, sent) = await HandshakeAgainstAsync(_ => endless);

        Assert.IsType<InvalidDataException>(failure);
        Assert.Contains("without ending a frame", failure!.Message);
        Assert.Single(StandInAgent.Frames(sent));
    }

    /// <summary>
    /// Two identical requests on one connection carry different proofs, so neither stands in for the other;
    /// and, the other way, two identical frames from the daemon are each proven for their own place, so the
    /// bridge hands back the frame inside each and refuses the one that arrives proven for a place already
    /// taken - a replay, or a reordering - ending the session there.
    /// </summary>
    [Fact]
    public async Task EachFrameIsProvenForItsPlaceOnTheConnection_InBothDirections()
    {
        byte[] key = Encoding.UTF8.GetBytes(Token);
        byte[] serverNonce = RandomNumberGenerator.GetBytes(WslAgentSession.ProofBytes);
        byte[] clientNonce = Array.Empty<byte>();
        string? firstRead = null, secondRead = null;
        bool provenSession = false;
        Exception? refusal = null;

        var (failure, sent) = await HandshakeAgainstAsync(
            nonce =>
            {
                clientNonce = nonce;
                // The CHALLENGE, then three frames on its heels: two proven for places 0 and 1, and a third
                // proven for place 1 again, which is what a replayed or reordered frame looks like.
                return string.Join("\n",
                    StandInAgent.Challenge(serverNonce, WslAgentSession.DaemonProof(key, nonce, serverNonce, provesFrames: true), framesProven: true),
                    StandInAgent.Proven(key, nonce, serverNonce, 0, ExitFrame),
                    StandInAgent.Proven(key, nonce, serverNonce, 1, ExitFrame),
                    StandInAgent.Proven(key, nonce, serverNonce, 1, ExitFrame));
            },
            async session =>
            {
                provenSession = session.FramesProven;
                await session.SendAsync(Request, default);
                await session.SendAsync(Request, default);
                firstRead = await session.ReadLineAsync(default);
                secondRead = await session.ReadLineAsync(default);
                refusal = await Record.ExceptionAsync(async () => await session.ReadLineAsync(default));
            });

        Assert.Null(failure);
        string[] frames = StandInAgent.Frames(sent);
        Assert.Equal(3, frames.Length);
        Assert.Equal(ExpectedProof(key, clientNonce, serverNonce, 0), ProofIn(frames[1]));
        Assert.Equal(ExpectedProof(key, clientNonce, serverNonce, 1), ProofIn(frames[2]));

        Assert.True(provenSession, "the daemon agreed to prove its frames and the session says so");
        Assert.Equal(ExitFrame, firstRead);
        Assert.Equal(ExitFrame, secondRead);
        var frameRefusal = Assert.IsType<WslAgentFrameException>(refusal);
        Assert.Contains("frame 2 did not prove itself", frameRefusal.Message);
    }

    private static string ExpectedProof(byte[] key, byte[] clientNonce, byte[] serverNonce, ulong sequence) =>
        WslAgentSession.Hex(WslAgentSession.RequestProof(key, clientNonce, serverNonce, sequence, Encoding.UTF8.GetBytes(Request)));

    private static string? ProofIn(string frame)
    {
        using var doc = JsonDocument.Parse(frame);
        return doc.RootElement.GetProperty("proof").GetString();
    }

    /// <summary>
    /// Opens a session against a stand-in that answers the HELLO with <paramref name="answer"/>, runs
    /// <paramref name="then"/> on it if one opened, and returns the failure and every byte sent.
    /// </summary>
    private static async Task<(Exception? Failure, byte[] Sent)> HandshakeAgainstAsync(
        Func<byte[], string> answer, Func<WslAgentSession, Task>? then = null)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            var standIn = Task.Run(async () =>
            {
                using var accepted = await listener.AcceptTcpClientAsync();
                using var stream = accepted.GetStream();
                return await StandInAgent.ImpersonateAsync(stream, answer);
            });

            Exception? failure = null;
            using (var client = new TcpClient())
            {
                await client.ConnectAsync(IPAddress.Loopback, port);
                try
                {
                    using var session = await WslAgentSession.OpenAsync(client.GetStream(), Token, default);
                    if (then is not null)
                    {
                        await then(session);
                    }
                }
                catch (Exception e)
                {
                    failure = e;
                }
            }

            return (failure, await standIn);
        }
        finally
        {
            listener.Stop();
        }
    }
}
