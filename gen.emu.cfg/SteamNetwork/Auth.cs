using SteamKit2;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using System.Text.Json;
using SteamKit2.Authentication;

namespace gen.emu.cfg.SteamNetwork;

public class Auth
{
  private static Auth? _instance;
  public static Auth Instance => _instance ??= new Auth();

  // Keep session tokens in memory only. Nothing is persisted between program runs.
  const bool PERSISTENT_LOGIN = false;
  const int MAX_LOGIN_ATTEMPTS = 3;

  readonly TimeSpan MaxReconnectDelay = TimeSpan.FromSeconds(10);

  TaskCompletionSource<SteamUser.LoggedOnCallback> activeLogin = new();
  TaskCompletionSource activeDisconnect = new();
  
  bool isRunning;
  bool attemptingConnection;
  TimeSpan reconnectDelay;
  int loginAttempts;

  SteamUser steamUser = default!;

  string? username;
  string? password;
  bool anonUser;

  string? sessionRefreshToken;
  string? sessionAccountName;
  string? sessionGuardData;


  public SteamUser GetSteamUser => isRunning ? steamUser : throw new InvalidOperationException("Not logged in");


  public void Init(string baseFolder)
  {
    if (isRunning)
    {
      return;
    }

    // Remove credentials created by older versions so they are not left on disk.
    // These are the only files this authentication class used in the credentials folder.
    var legacyCredentialsDirectory = Path.Combine(baseFolder, "credentials");
    if (!Directory.Exists(legacyCredentialsDirectory))
    {
      return;
    }

    foreach (var filename in new[] { "refresh_tk", "acname", "guard" })
    {
      var filepath = Path.Combine(legacyCredentialsDirectory, filename);
      try
      {
        if (File.Exists(filepath))
        {
          File.Delete(filepath);
        }
      }
      catch
      {
        // Authentication remains non-persistent even if legacy-file cleanup fails.
      }
    }

    try
    {
      if (!Directory.EnumerateFileSystemEntries(legacyCredentialsDirectory).Any())
      {
        Directory.Delete(legacyCredentialsDirectory);
      }
    }
    catch
    {
      // Do not make login dependent on cleanup of old files.
    }
  }

  public async Task<SteamUser.LoggedOnCallback> LoginAsync(string? username, string? password, bool anon = false)
  {
    if (isRunning)
    {
      return await activeLogin.Task.ConfigureAwait(false);
    }

    ResetState();

    isRunning = true;
    attemptingConnection = true;

    this.username = username;
    this.password = password;
    anonUser = anon;

    // get the steamuser handler, which is used for logging on after successfully connecting
    steamUser = Client.Instance.GetSteamClient.GetHandler<SteamUser>() ?? throw new NullReferenceException("Couldn't get SteamUser instance");

    // create our callback handling loop
    _ = Task.Run(() =>
    {
      while (isRunning)
      {
        // in order for the callbacks to get routed, they need to be handled by the manager
        Client.Instance.GetCallbackManager.RunWaitCallbacks(TimeSpan.FromSeconds(1));
      }
    });

    await Task.Yield();

    // register a few callbacks we're interested in
    // these are registered upon creation to a callback manager, which will then route the callbacks
    // to the functions specified
    Client.Instance.GetCallbackManager.Subscribe<SteamClient.ConnectedCallback>(OnConnected);
    Client.Instance.GetCallbackManager.Subscribe<SteamClient.DisconnectedCallback>(OnDisconnected);

    Client.Instance.GetCallbackManager.Subscribe<SteamUser.LoggedOnCallback>(OnLoggedOn);
    Client.Instance.GetCallbackManager.Subscribe<SteamUser.LoggedOffCallback>(OnLoggedOff);

    // initiate the connection
    Client.Instance.GetSteamClient.Connect();

    return await activeLogin.Task.ConfigureAwait(false);
  }

  public Task ShutdownAsync()
  {
    if (!isRunning)
    {
      return Task.CompletedTask;
    }

    attemptingConnection = false;
    loginAttempts = MAX_LOGIN_ATTEMPTS;
    steamUser?.LogOff();
    Client.Instance.GetSteamClient.Disconnect();
    return activeDisconnect.Task;
  }


  void ResetState()
  {
    activeLogin = new();
    activeDisconnect = new();

    isRunning = false;
    attemptingConnection = false;

    // connection to steam takes a consistent amount of **trials** not seconds!
    // around 4-6 times, it won't matter if we started with a big delay or a small delay
    // in either cases we have to try 4-6 times
    reconnectDelay = TimeSpan.FromMilliseconds(10);

    loginAttempts = 0;

    steamUser = null!;

    username = null;
    password = null;
    sessionRefreshToken = null;
    sessionAccountName = null;
    sessionGuardData = null;
    anonUser = false;
  }


  async Task<AuthPollResult?> AttemptCleanLogin(string? guardData)
  {
    if (string.IsNullOrEmpty(username) || string.IsNullOrEmpty(password))
    {
      throw new InvalidOperationException("Empty username or password");
    }

    // Begin authenticating via credentials
    var authSession = await Client.Instance.GetSteamClient.Authentication.BeginAuthSessionViaCredentialsAsync(new AuthSessionDetails
    {
      Username = username,
      Password = password,
      IsPersistentSession = PERSISTENT_LOGIN,

      // Any guard data is kept in memory only for this process.
      GuardData = guardData,

      /// <see cref="UserConsoleAuthenticator"/> is the default authenticator implemention provided by SteamKit
      /// for ease of use which blocks the thread and asks for user input to enter the code.
      /// However, if you require special handling (e.g. you have the TOTP secret and can generate codes on the fly),
      /// you can implement your own <see cref="SteamKit2.Authentication.IAuthenticator"/>.
      Authenticator = new UserConsoleAuthenticator(),
    }).ConfigureAwait(false);

    // Starting polling Steam for authentication response
    var pollResponse = await authSession.PollingWaitForResultAsync().ConfigureAwait(false);
    return pollResponse;
  }

  void StoreNewLoginData(AuthPollResult? pollResponse)
  {
    if (pollResponse is null)
    {
      throw new InvalidOperationException("Empty auth response");
    }

    // Keep the short-lived session data in memory for reconnects only.
    // It is never written to disk and is discarded when the process exits.
    sessionGuardData = pollResponse.NewGuardData;
    sessionRefreshToken = pollResponse.RefreshToken;
    sessionAccountName = !string.IsNullOrEmpty(pollResponse.AccountName)
      ? pollResponse.AccountName
      : username;
  }



  void OnConnected(SteamClient.ConnectedCallback callback)
  {
    attemptingConnection = false;

    if (anonUser)
    {
      AnonLogin();
    }
    else
    {
      Task.Run(RealLogin);
    }
  }

  void AnonLogin()
  {
    steamUser.LogOnAnonymous(new SteamUser.AnonymousLogOnDetails
    {
      CellID = Client.Instance.GetCellId,
    });
  }

  async Task RealLogin()
  {
    if (string.IsNullOrEmpty(sessionRefreshToken))
    {
      try
      {
        var pollResponse = await AttemptCleanLogin(sessionGuardData).ConfigureAwait(false);
        StoreNewLoginData(pollResponse);
      }
      catch (Exception e)
      {
        password = null;
        activeLogin.TrySetException(e);
        attemptingConnection = false;
        loginAttempts = MAX_LOGIN_ATTEMPTS;
        Client.Instance.GetSteamClient.Disconnect();
        return;
      }
    }

    if (string.IsNullOrEmpty(sessionAccountName) || string.IsNullOrEmpty(sessionRefreshToken))
    {
      activeLogin.TrySetException(new InvalidOperationException("Steam authentication did not return a usable session token"));
      attemptingConnection = false;
      loginAttempts = MAX_LOGIN_ATTEMPTS;
      Client.Instance.GetSteamClient.Disconnect();
      return;
    }

    // Log on using the in-memory session token. SteamKit is explicitly told not to remember it.
    steamUser.LogOn(new SteamUser.LogOnDetails
    {
      Username = sessionAccountName,
      AccessToken = sessionRefreshToken,
      ShouldRememberPassword = false,
    });
  }



  void OnLoggedOn(SteamUser.LoggedOnCallback callback)
  {
    loginAttempts++;

    if (callback.Result != EResult.OK)
    {
      if (callback.Result == EResult.TryAnotherCM) // timeout for 2FA/email auth
      {
        activeLogin.TrySetException(new InvalidOperationException($"Unable to login (timeout), result={callback.Result}, extended result={callback.ExtendedResult}"));
        attemptingConnection = false;
        loginAttempts = MAX_LOGIN_ATTEMPTS;
        Client.Instance.GetSteamClient.Disconnect();
      }

      // OnDisconnected callback will be triggered and a clean login attempt will be made
      return;
    }

    // at this point, we'd be able to perform actions on Steam

    // save the current cellid somewhere. if we lose our saved server list, we can use this when retrieving
    // servers from the Steam Directory.
    Client.Instance.TryWriteLastCellId(callback.CellID);

    password = null;
    activeLogin.TrySetResult(callback);
  }

  void OnLoggedOff(SteamUser.LoggedOffCallback callback)
  {
    //Console.WriteLine($"Logged off: {callback.Result}");
  }

  async void OnDisconnected(SteamClient.DisconnectedCallback callback)
  {
    if (!attemptingConnection)
    {
      if (loginAttempts < MAX_LOGIN_ATTEMPTS)
      {
        // next attempts are done with a clean state in case we have bad credentials from last attempt
        if (!anonUser)
        {
          sessionRefreshToken = null;
          sessionAccountName = null;
          sessionGuardData = null;
        }
        attemptingConnection = true;
        // initiate the connection again
        Client.Instance.GetSteamClient.Connect();
      }
      else // we consumed all available login attempts
      {
        isRunning = false;
        activeDisconnect.TrySetResult();
        activeLogin.TrySetException(new InvalidOperationException($"Disconnected"));
      }

      return;
    }

    // See the note in ResetState(), uncomment this line to check the timing vs attempts
    //Console.WriteLine($"{DateTime.Now} connecting in {reconnectDelay} ...");
    await Task.Delay(reconnectDelay).ConfigureAwait(false);
    reconnectDelay *= 1.5;
    if (reconnectDelay > MaxReconnectDelay)
    {
      reconnectDelay = MaxReconnectDelay;
    }
    Client.Instance.GetSteamClient.Connect();
  }



  // This is simply showing how to parse JWT, this is not required to login to Steam
  void ParseJsonWebToken(string? token, string name)
  {
    if (string.IsNullOrEmpty(token))
    {
      return;
    }

    // You can use a JWT library to do the parsing for you
    var tokenComponents = token.Split('.');

    // Fix up base64url to normal base64
    var base64 = tokenComponents[1].Replace('-', '+').Replace('_', '/');

    if (base64.Length % 4 != 0)
    {
      base64 += new string('=', 4 - base64.Length % 4);
    }

    var payloadBytes = Convert.FromBase64String(base64);

    // Payload can be parsed as JSON, and then fields such expiration date, scope, etc can be accessed
    var payload = JsonDocument.Parse(payloadBytes);

    // For brevity we will simply output formatted json to console
    var formatted = JsonSerializer.Serialize(payload, new JsonSerializerOptions
    {
      WriteIndented = true,
    });
    Console.WriteLine($"{name}: '{token}'");
    Console.WriteLine($"{formatted}");
    Console.WriteLine();
  }


}
