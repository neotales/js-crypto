using Microsoft.ClearScript;
using Microsoft.ClearScript.JavaScript;
using Microsoft.ClearScript.V8;

if (args.Length != 1)
{
    Console.Error.WriteLine("usage: ClearScriptHost <suite.iife.js>");
    return 2;
}
var entry = Path.GetFullPath(args[0]);
if (!File.Exists(entry))
{
    Console.Error.WriteLine($"missing entry: {entry}");
    return 2;
}
using var engine = new V8ScriptEngine();
engine.AddHostType(typeof(Console));
engine.Execute("globalThis.console={log:function(){var a=[];for(var i=0;i<arguments.length;i++)a.push(String(arguments[i]));Console.WriteLine(a.join(' '));},error:function(e){Console.Error.WriteLine(String(e));}};");
engine.DocumentSettings.AccessFlags = DocumentAccessFlags.EnableFileLoading;
engine.DocumentSettings.SearchPath = Path.GetDirectoryName(entry)!;
engine.Execute(File.ReadAllText(entry));
// Drain promise jobs to completion. The suite emits its required PASS marker
// only in the run() fulfillment callback.
var deadline = DateTime.UtcNow.AddSeconds(55);
while (DateTime.UtcNow < deadline)
{
    engine.Execute("void 0;");
    Thread.Sleep(10);
}
return 0;
