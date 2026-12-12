using System;
using System.IO;
using System.Reflection;
using System.Text.RegularExpressions;
using Microsoft.CodeAnalysis.CSharp.Scripting;

class Extra
{
    void Re(string input, string pattern)
    {
        // ruleid: nervve.csharp.regex-without-timeout
        var a = new Regex(pattern);
        // ruleid: nervve.csharp.regex-without-timeout
        Regex.IsMatch(input, pattern);
        // ok: nervve.csharp.regex-without-timeout
        var b = new Regex(pattern, RegexOptions.None, TimeSpan.FromSeconds(1));
        // ok: nervve.csharp.regex-without-timeout
        var c = new Regex(pattern, RegexOptions.NonBacktracking);
    }

    async void Eval(string code)
    {
        // ruleid: nervve.csharp.runtime-code-evaluation
        await CSharpScript.EvaluateAsync(code);
        // ok: nervve.csharp.runtime-code-evaluation
        await CSharpScript.EvaluateAsync("1 + 1");
    }

    void Load(string path)
    {
        // ruleid: nervve.csharp.assembly-loaded-from-variable
        Assembly.LoadFrom(path);
        // ok: nervve.csharp.assembly-loaded-from-variable
        Assembly.LoadFrom("/opt/app/Plugin.dll");
    }

    void Log(ILogger logger, string user, string password)
    {
        // ruleid: nervve.csharp.secret-written-to-log
        logger.LogInformation("login {0}", password);
        // ok: nervve.csharp.secret-written-to-log
        logger.LogInformation("login {0}", user);
    }

    void Up(Microsoft.AspNetCore.Http.IFormFile file, string dir)
    {
        // ruleid: nervve.csharp.upload-saved-under-client-name
        var p = Path.Combine(dir, file.FileName);
        // ok: nervve.csharp.upload-saved-under-client-name
        var q = Path.Combine(dir, Guid.NewGuid().ToString());
    }
}
