using System.Reflection;
using Microsoft.Identity.Abstractions;
using Xunit;

namespace SampleTests;

// Replaces only the token boundary. Production Graph/DownstreamApi clients still choose the auth flow,
// scopes, URL, HTTP method and serialization. A proxy is used because SDK versions reach the same delegated
// request through different interface methods, and newer versions add methods.
public class DelegatedHeader : DispatchProxy
{
    private string[] expectedScopes;
    private int calls;

    internal static IAuthorizationHeaderProvider For(params string[] expectedScopes)
    {
        var provider = Create<IAuthorizationHeaderProvider, DelegatedHeader>();
        ((DelegatedHeader)(object)provider).expectedScopes = expectedScopes;
        return provider;
    }

    internal static void Verify(IAuthorizationHeaderProvider provider) =>
        Assert.True(((DelegatedHeader)(object)provider).calls > 0, "No delegated token was requested");

    protected override object Invoke(MethodInfo method, object[] args)
    {
        var options = args.OfType<AuthorizationHeaderProviderOptions>().FirstOrDefault();
        var delegated = method.Name == "CreateAuthorizationHeaderForUserAsync" ||
            method.Name == "CreateAuthorizationHeaderAsync" && options?.RequestAppToken != true;
        if (!delegated || method.ReturnType != typeof(Task<string>))
            throw new InvalidOperationException("Test fixture only issues delegated user tokens, not " + method);
        Assert.Equal(expectedScopes, (IEnumerable<string>)args[0], StringComparer.OrdinalIgnoreCase);
        calls++;
        return Task.FromResult("Bearer delegated-fixture");
    }
}