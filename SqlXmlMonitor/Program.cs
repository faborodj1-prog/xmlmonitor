using Dapper;
using Npgsql;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddCors(o => o.AddDefaultPolicy(p =>
    p.AllowAnyOrigin().AllowAnyMethod().AllowAnyHeader()));

var app = builder.Build();
app.UseCors();
app.UseStaticFiles();

// ── Conexão e variáveis de ambiente ──────────────────────────────────────────
static string ConvertUrl(string url)
{
    if (!url.StartsWith("postgresql://") && !url.StartsWith("postgres://")) return url;
    var uri  = new Uri(url);
    var info = uri.UserInfo.Split(':', 2);
    var user = Uri.UnescapeDataString(info[0]);
    var pass = info.Length > 1 ? Uri.UnescapeDataString(info[1]) : "";
    return $"Host={uri.Host};Port={uri.Port};Database={uri.AbsolutePath.TrimStart('/')};" +
           $"Username={user};Password={pass};SSL Mode=Require;Trust Server Certificate=true;";
}

var rawUrl    = Environment.GetEnvironmentVariable("DATABASE_URL")
             ?? app.Configuration.GetConnectionString("DefaultConnection")
             ?? throw new Exception("DATABASE_URL nao configurada.");
var connStr   = ConvertUrl(rawUrl);
var xmlApiKey = Environment.GetEnvironmentVariable("XML_API_KEY")   ?? "dev-xml-key";
var adminPw   = Environment.GetEnvironmentVariable("XML_ADMIN_PW")  ?? "admin";
var jwtSecret = Environment.GetEnvironmentVariable("JWT_SECRET")    ?? "sqlxmlmonitor-secret-dev";

// ── Helpers de auth ───────────────────────────────────────────────────────────
static string HashSenha(string senha) =>
    Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(senha)));

static string GerarToken() =>
    Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))
        .Replace('+','-').Replace('/','_').Replace("=","");

string CriarJwt(int contatoId, string login, bool isAdmin)
{
    var header  = Base64Url(JsonSerializer.Serialize(new { alg = "HS256", typ = "JWT" }));
    var payload = Base64Url(JsonSerializer.Serialize(new
    {
        sub   = contatoId,
        login,
        admin = isAdmin,
        exp   = DateTimeOffset.UtcNow.AddHours(24).ToUnixTimeSeconds()
    }));
    var sig = Base64UrlB(HMACSHA256.HashData(
        Encoding.UTF8.GetBytes(jwtSecret),
        Encoding.UTF8.GetBytes($"{header}.{payload}")));
    return $"{header}.{payload}.{sig}";
}

static string Base64Url(string s) =>
    Convert.ToBase64String(Encoding.UTF8.GetBytes(s))
        .Replace('+','-').Replace('/','_').TrimEnd('=');

static string Base64UrlB(byte[] b) =>
    Convert.ToBase64String(b).Replace('+','-').Replace('/','_').TrimEnd('=');

(int? contatoId, bool isAdmin) ValidarJwt(string token)
{
    try
    {
        var parts = token.Split('.');
        if (parts.Length != 3) return (null, false);
        var sig = Base64UrlB(HMACSHA256.HashData(
            Encoding.UTF8.GetBytes(jwtSecret),
            Encoding.UTF8.GetBytes($"{parts[0]}.{parts[1]}")));
        if (sig != parts[2]) return (null, false);
        var json = Encoding.UTF8.GetString(Convert.FromBase64String(
            parts[1].Replace('-','+').Replace('_','/') + new string('=', (4 - parts[1].Length % 4) % 4)));
        using var doc = JsonDocument.Parse(json);
        var exp = doc.RootElement.GetProperty("exp").GetInt64();
        if (DateTimeOffset.UtcNow.ToUnixTimeSeconds() > exp) return (null, false);
        var id    = doc.RootElement.GetProperty("sub").GetInt32();
        var admin = doc.RootElement.TryGetProperty("admin", out var a) && a.GetBoolean();
        return (id, admin);
    }
    catch { return (null, false); }
}

(int? contatoId, bool isAdmin) AuthJwt(HttpContext ctx)
{
    var auth = ctx.Request.Headers.Authorization.FirstOrDefault() ?? "";
    if (!auth.StartsWith("Bearer ")) return (null, false);
    return ValidarJwt(auth[7..]);
}

bool AuthAdmin(HttpContext ctx)
{
    var pw = ctx.Request.Headers["X-Admin-Password"].FirstOrDefault() ?? "";
    return pw == adminPw;
}

bool AuthXmlKey(HttpContext ctx)
{
    var key = ctx.Request.Headers["X-Xml-Api-Key"].FirstOrDefault() ?? "";
    return key == xmlApiKey;
}

// ── Migração automática ───────────────────────────────────────────────────────
await using (var conn = new NpgsqlConnection(connStr))
{
    await conn.OpenAsync();

    await conn.ExecuteAsync(@"
        CREATE TABLE IF NOT EXISTS ""Xmls"" (
            ""Chave""           TEXT PRIMARY KEY,
            ""ClienteCNPJ""     TEXT NOT NULL DEFAULT '',
            ""ClienteNome""     TEXT NOT NULL DEFAULT '',
            ""Tipo""            TEXT NOT NULL DEFAULT 'NFC-e',
            ""Status""          TEXT NOT NULL DEFAULT 'Autorizado',
            ""Numero""          INTEGER,
            ""DataEmissao""     DATE,
            ""XmlAutorizado""   TEXT,
            ""XmlCancelamento"" TEXT,
            ""RecebidoEm""      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            ""AtualizadoEm""    TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE INDEX IF NOT EXISTS idx_xmls_cnpj  ON ""Xmls""(""ClienteCNPJ"");
        CREATE INDEX IF NOT EXISTS idx_xmls_data  ON ""Xmls""(""DataEmissao"" DESC);
        CREATE INDEX IF NOT EXISTS idx_xmls_tipo  ON ""Xmls""(""Tipo"");
        CREATE INDEX IF NOT EXISTS idx_xmls_status ON ""Xmls""(""Status"");

        CREATE TABLE IF NOT EXISTS ""Contatos"" (
            ""Id""       SERIAL PRIMARY KEY,
            ""Login""    TEXT UNIQUE NOT NULL,
            ""SenhaHash"" TEXT NOT NULL,
            ""Nome""     TEXT NOT NULL DEFAULT '',
            ""Ativo""    BOOLEAN NOT NULL DEFAULT true,
            ""CriadoEm"" TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );

        CREATE TABLE IF NOT EXISTS ""ContatoClientes"" (
            ""ContatoId""   INTEGER NOT NULL REFERENCES ""Contatos""(""Id"") ON DELETE CASCADE,
            ""ClienteCNPJ"" TEXT NOT NULL,
            PRIMARY KEY (""ContatoId"", ""ClienteCNPJ"")
        );

        CREATE TABLE IF NOT EXISTS ""AdminConfig"" (
            ""Id""                     INTEGER PRIMARY KEY DEFAULT 1,
            ""XmlSyncIntervalMinutos"" INTEGER NOT NULL DEFAULT 15,
            ""RetencaoDias""           INTEGER NOT NULL DEFAULT 15,
            ""UpdatedAt""              TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        INSERT INTO ""AdminConfig"" (""Id"") VALUES (1) ON CONFLICT DO NOTHING;
        ALTER TABLE ""AdminConfig"" ADD COLUMN IF NOT EXISTS ""RetencaoDias"" INTEGER NOT NULL DEFAULT 15;
    ");
}

// ════════════════════════════════════════════════════════════════════════════
// POST /api/xml  — motor envia XML (X-Xml-Api-Key)
// ════════════════════════════════════════════════════════════════════════════
app.MapPost("/api/xml", async (HttpContext ctx) =>
{
    if (!AuthXmlKey(ctx)) return Results.Unauthorized();

    var body = await ctx.Request.ReadFromJsonAsync<XmlPayload>();
    if (body is null || string.IsNullOrWhiteSpace(body.Chave)) return Results.BadRequest("Chave obrigatoria.");

    await using var conn = new NpgsqlConnection(connStr);
    await conn.ExecuteAsync(@"
        INSERT INTO ""Xmls"" (
            ""Chave"", ""ClienteCNPJ"", ""ClienteNome"", ""Tipo"", ""Status"",
            ""Numero"", ""DataEmissao"", ""XmlAutorizado"", ""XmlCancelamento"", ""AtualizadoEm""
        ) VALUES (
            @Chave, @ClienteCnpj, @ClienteNome, @Tipo, @Status,
            @Numero, @DataEmissao, @XmlAutorizado, @XmlCancelamento, NOW()
        )
        ON CONFLICT(""Chave"") DO UPDATE SET
            ""Status""          = EXCLUDED.""Status"",
            ""XmlAutorizado""   = EXCLUDED.""XmlAutorizado"",
            ""XmlCancelamento"" = EXCLUDED.""XmlCancelamento"",
            ""ClienteNome""     = CASE WHEN EXCLUDED.""ClienteNome"" <> '' THEN EXCLUDED.""ClienteNome"" ELSE ""Xmls"".""ClienteNome"" END,
            ""AtualizadoEm""    = NOW()",
        new
        {
            body.Chave,
            ClienteCnpj    = body.ClienteCnpj  ?? "",
            ClienteNome    = body.ClienteNome  ?? "",
            Tipo           = body.Tipo         ?? "NFC-e",
            Status         = body.Status       ?? "Autorizado",
            body.Numero,
            DataEmissao    = body.DataEmissao,
            XmlAutorizado  = body.XmlAutorizado,
            XmlCancelamento = body.XmlCancelamento
        });

    return Results.Ok(new { ok = true });
});

// ════════════════════════════════════════════════════════════════════════════
// GET /api/admin/config — motor busca intervalo e retencao remotos (X-Xml-Api-Key)
// ════════════════════════════════════════════════════════════════════════════
app.MapGet("/api/admin/config", async (HttpContext ctx) =>
{
    if (!AuthXmlKey(ctx) && !AuthAdmin(ctx)) return Results.Unauthorized();
    await using var conn = new NpgsqlConnection(connStr);
    var row = await conn.QueryFirstOrDefaultAsync(
        @"SELECT ""XmlSyncIntervalMinutos"", ""RetencaoDias"" FROM ""AdminConfig"" WHERE ""Id"" = 1");
    return Results.Ok(new {
        xmlSyncIntervalMinutos = (int)(row?.XmlSyncIntervalMinutos ?? 15),
        retencaoDias           = (int)(row?.RetencaoDias ?? 15)
    });
});

// PUT /api/admin/config — admin altera intervalo e retenção
app.MapPut("/api/admin/config", async (HttpContext ctx) =>
{
    if (!AuthAdmin(ctx)) return Results.Unauthorized();
    var body = await ctx.Request.ReadFromJsonAsync<AdminConfigPayload>();
    if (body is null) return Results.BadRequest();
    await using var conn = new NpgsqlConnection(connStr);
    await conn.ExecuteAsync(
        @"UPDATE ""AdminConfig"" SET
            ""XmlSyncIntervalMinutos"" = @i,
            ""RetencaoDias""           = @r,
            ""UpdatedAt""              = NOW()
          WHERE ""Id"" = 1",
        new { i = body.XmlSyncIntervalMinutos, r = body.RetencaoDias });
    return Results.Ok(new { ok = true });
});

// ════════════════════════════════════════════════════════════════════════════
// AUTH — contadores
// ════════════════════════════════════════════════════════════════════════════
app.MapPost("/api/auth/login", async (HttpContext ctx) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<LoginPayload>();
    if (body is null) return Results.BadRequest();

    await using var conn = new NpgsqlConnection(connStr);
    var c = await conn.QueryFirstOrDefaultAsync<ContatoRow>(
        @"SELECT ""Id"", ""Login"", ""SenhaHash"", ""Nome"", ""Ativo""
          FROM ""Contatos"" WHERE ""Login"" = @l",
        new { l = body.Login ?? "" });

    if (c is null || !c.Ativo) return Results.Unauthorized();
    if (c.SenhaHash != HashSenha(body.Senha ?? "")) return Results.Unauthorized();

    var token = CriarJwt(c.Id, c.Login, isAdmin: false);
    var cnpjs = (await conn.QueryAsync<string>(
        @"SELECT ""ClienteCNPJ"" FROM ""ContatoClientes"" WHERE ""ContatoId"" = @id",
        new { id = c.Id })).ToList();

    return Results.Ok(new { token, nome = c.Nome, clientesCnpj = cnpjs });
});

// Login admin (retorna token com admin=true)
app.MapPost("/api/auth/admin", async (HttpContext ctx) =>
{
    var body = await ctx.Request.ReadFromJsonAsync<AdminLoginPayload>();
    if (body?.Senha != adminPw) return Results.Unauthorized();
    var token = CriarJwt(0, "admin", isAdmin: true);
    return Results.Ok(new { token });
});

// ════════════════════════════════════════════════════════════════════════════
// GET /api/xmls — lista XMLs do contador autenticado
// Filtros: ?mes=6&ano=2026&tipo=NFC-e&status=Autorizado&pagina=1
// ════════════════════════════════════════════════════════════════════════════
app.MapGet("/api/xmls", async (HttpContext ctx,
    int? mes = null, int? ano = null,
    string? tipo = null, string? status = null,
    int pagina = 1) =>
{
    var (contatoId, isAdmin) = AuthJwt(ctx);
    if (contatoId is null) return Results.Unauthorized();

    await using var conn = new NpgsqlConnection(connStr);

    List<string> cnpjs;
    if (isAdmin)
    {
        cnpjs = (await conn.QueryAsync<string>(
            @"SELECT DISTINCT ""ClienteCNPJ"" FROM ""Xmls""")).ToList();
    }
    else
    {
        cnpjs = (await conn.QueryAsync<string>(
            @"SELECT ""ClienteCNPJ"" FROM ""ContatoClientes"" WHERE ""ContatoId"" = @id",
            new { id = contatoId })).ToList();
    }

    if (cnpjs.Count == 0) return Results.Ok(new { total = 0, paginas = 0, items = Array.Empty<object>() });

    var where  = new List<string> { @"""ClienteCNPJ"" = ANY(@cnpjs)" };
    var prms   = new DynamicParameters();
    prms.Add("cnpjs", cnpjs.ToArray());

    if (mes  is not null) { where.Add(@"EXTRACT(MONTH FROM ""DataEmissao"") = @mes"); prms.Add("mes",  mes); }
    if (ano  is not null) { where.Add(@"EXTRACT(YEAR  FROM ""DataEmissao"") = @ano"); prms.Add("ano",  ano); }
    if (!string.IsNullOrWhiteSpace(tipo))   { where.Add(@"""Tipo"" = @tipo");   prms.Add("tipo",   tipo);   }
    if (!string.IsNullOrWhiteSpace(status)) { where.Add(@"""Status"" = @status"); prms.Add("status", status); }

    var sql     = $@"SELECT COUNT(*) FROM ""Xmls"" WHERE {string.Join(" AND ", where)}";
    var total   = await conn.ExecuteScalarAsync<int>(sql, prms);
    var limit   = 100;
    var offset  = (pagina - 1) * limit;
    prms.Add("lim", limit);
    prms.Add("off", offset);

    var sqlData = $@"
        SELECT ""Chave"", ""ClienteCNPJ"", ""ClienteNome"", ""Tipo"", ""Status"",
               ""Numero"", ""DataEmissao"", ""AtualizadoEm""
        FROM ""Xmls""
        WHERE {string.Join(" AND ", where)}
        ORDER BY ""DataEmissao"" DESC, ""AtualizadoEm"" DESC
        LIMIT @lim OFFSET @off";

    var rows = await conn.QueryAsync(sqlData, prms);
    return Results.Ok(new { total, paginas = (int)Math.Ceiling(total / (double)limit), items = rows });
});

// ════════════════════════════════════════════════════════════════════════════
// GET /api/xmls/{chave}/download — baixa XML individual
// ════════════════════════════════════════════════════════════════════════════
app.MapGet("/api/xmls/{chave}/download", async (HttpContext ctx, string chave) =>
{
    var (contatoId, isAdmin) = AuthJwt(ctx);
    if (contatoId is null) return Results.Unauthorized();

    await using var conn = new NpgsqlConnection(connStr);
    var row = await conn.QueryFirstOrDefaultAsync<XmlRow>(
        @"SELECT ""Chave"", ""ClienteCNPJ"", ""Status"", ""Tipo"",
                 ""XmlAutorizado"", ""XmlCancelamento""
          FROM ""Xmls"" WHERE ""Chave"" = @c", new { c = chave });

    if (row is null) return Results.NotFound();

    // Verifica acesso (admin vê tudo; contador só seus clientes)
    if (!isAdmin)
    {
        var cnpjs = (await conn.QueryAsync<string>(
            @"SELECT ""ClienteCNPJ"" FROM ""ContatoClientes"" WHERE ""ContatoId"" = @id",
            new { id = contatoId })).ToList();
        if (!cnpjs.Contains(row.ClienteCNPJ)) return Results.Forbid();
    }

    var xml     = row.Status == "Cancelado" ? (row.XmlCancelamento ?? row.XmlAutorizado) : row.XmlAutorizado;
    if (string.IsNullOrEmpty(xml)) return Results.NotFound("XML nao disponivel.");
    var tipo    = row.Tipo.Replace("-", "").ToLower(); // nfce ou nfe
    var fname   = $"{tipo}_{row.Chave}.xml";
    var bytes   = Encoding.UTF8.GetBytes(xml);
    return Results.File(bytes, "application/xml", fname);
});

// ════════════════════════════════════════════════════════════════════════════
// POST /api/xmls/download — baixa múltiplos XMLs como ZIP
// Body: { "chaves": ["44digits", ...] }
// ════════════════════════════════════════════════════════════════════════════
app.MapPost("/api/xmls/download", async (HttpContext ctx) =>
{
    var (contatoId, isAdmin) = AuthJwt(ctx);
    if (contatoId is null) return Results.Unauthorized();

    var body = await ctx.Request.ReadFromJsonAsync<DownloadZipPayload>();
    if (body?.Chaves is null || body.Chaves.Length == 0) return Results.BadRequest("Chaves obrigatorias.");

    await using var conn = new NpgsqlConnection(connStr);

    List<string> cnpjsPermitidos = new();
    if (!isAdmin)
    {
        cnpjsPermitidos = (await conn.QueryAsync<string>(
            @"SELECT ""ClienteCNPJ"" FROM ""ContatoClientes"" WHERE ""ContatoId"" = @id",
            new { id = contatoId })).ToList();
    }

    var rows = (await conn.QueryAsync<XmlRow>(
        @"SELECT ""Chave"", ""ClienteCNPJ"", ""Tipo"", ""Status"",
                 ""XmlAutorizado"", ""XmlCancelamento""
          FROM ""Xmls""
          WHERE ""Chave"" = ANY(@chaves)",
        new { chaves = body.Chaves })).ToList();

    using var ms  = new MemoryStream();
    using var zip = new ZipArchive(ms, ZipArchiveMode.Create, true);

    foreach (var row in rows)
    {
        if (!isAdmin && !cnpjsPermitidos.Contains(row.ClienteCNPJ)) continue;
        var xml = row.Status == "Cancelado" ? (row.XmlCancelamento ?? row.XmlAutorizado) : row.XmlAutorizado;
        if (string.IsNullOrEmpty(xml)) continue;
        var tipo  = row.Tipo.Replace("-", "").ToLower();
        var entry = zip.CreateEntry($"{tipo}_{row.Chave}.xml");
        using var stream = entry.Open();
        await stream.WriteAsync(Encoding.UTF8.GetBytes(xml));
    }

    zip.Dispose();
    return Results.File(ms.ToArray(), "application/zip", $"xmls_{DateTime.Now:yyyyMMdd_HHmm}.zip");
});

// ════════════════════════════════════════════════════════════════════════════
// ADMIN — Contadores
// ════════════════════════════════════════════════════════════════════════════
app.MapGet("/api/admin/contatos", async (HttpContext ctx) =>
{
    if (!AuthAdmin(ctx)) return Results.Unauthorized();
    await using var conn = new NpgsqlConnection(connStr);
    var contatos = await conn.QueryAsync(
        @"SELECT c.""Id"", c.""Login"", c.""Nome"", c.""Ativo"", c.""CriadoEm"",
                 COUNT(cc.""ClienteCNPJ"") AS clientes
          FROM ""Contatos"" c
          LEFT JOIN ""ContatoClientes"" cc ON cc.""ContatoId"" = c.""Id""
          GROUP BY c.""Id"" ORDER BY c.""Nome""");
    return Results.Ok(contatos);
});

app.MapPost("/api/admin/contatos", async (HttpContext ctx) =>
{
    if (!AuthAdmin(ctx)) return Results.Unauthorized();
    var body = await ctx.Request.ReadFromJsonAsync<NovoContatoPayload>();
    if (body is null || string.IsNullOrWhiteSpace(body.Login)) return Results.BadRequest();
    await using var conn = new NpgsqlConnection(connStr);
    var id = await conn.ExecuteScalarAsync<int>(
        @"INSERT INTO ""Contatos"" (""Login"", ""SenhaHash"", ""Nome"")
          VALUES (@login, @hash, @nome) RETURNING ""Id""",
        new { login = body.Login, hash = HashSenha(body.Senha ?? ""), nome = body.Nome ?? "" });
    return Results.Ok(new { id });
});

app.MapPut("/api/admin/contatos/{id}/senha", async (HttpContext ctx, int id) =>
{
    if (!AuthAdmin(ctx)) return Results.Unauthorized();
    var body = await ctx.Request.ReadFromJsonAsync<AlterarSenhaPayload>();
    if (body is null) return Results.BadRequest();
    await using var conn = new NpgsqlConnection(connStr);
    await conn.ExecuteAsync(
        @"UPDATE ""Contatos"" SET ""SenhaHash"" = @h WHERE ""Id"" = @id",
        new { h = HashSenha(body.Senha ?? ""), id });
    return Results.Ok(new { ok = true });
});

app.MapDelete("/api/admin/contatos/{id}", async (HttpContext ctx, int id) =>
{
    if (!AuthAdmin(ctx)) return Results.Unauthorized();
    await using var conn = new NpgsqlConnection(connStr);
    await conn.ExecuteAsync(@"DELETE FROM ""Contatos"" WHERE ""Id"" = @id", new { id });
    return Results.Ok(new { ok = true });
});

// Clientes vinculados a um contador
app.MapGet("/api/admin/contatos/{id}/clientes", async (HttpContext ctx, int id) =>
{
    if (!AuthAdmin(ctx)) return Results.Unauthorized();
    await using var conn = new NpgsqlConnection(connStr);
    var rows = await conn.QueryAsync(
        @"SELECT cc.""ClienteCNPJ"",
                 (SELECT ""ClienteNome"" FROM ""Xmls"" WHERE ""ClienteCNPJ"" = cc.""ClienteCNPJ"" LIMIT 1) AS nome
          FROM ""ContatoClientes"" cc WHERE cc.""ContatoId"" = @id", new { id });
    return Results.Ok(rows);
});

app.MapPost("/api/admin/contatos/{id}/clientes", async (HttpContext ctx, int id) =>
{
    if (!AuthAdmin(ctx)) return Results.Unauthorized();
    var body = await ctx.Request.ReadFromJsonAsync<VincularClientePayload>();
    if (body is null || string.IsNullOrWhiteSpace(body.ClienteCnpj)) return Results.BadRequest();
    await using var conn = new NpgsqlConnection(connStr);
    await conn.ExecuteAsync(
        @"INSERT INTO ""ContatoClientes"" (""ContatoId"", ""ClienteCNPJ"")
          VALUES (@id, @cnpj) ON CONFLICT DO NOTHING",
        new { id, cnpj = body.ClienteCnpj });
    return Results.Ok(new { ok = true });
});

app.MapDelete("/api/admin/contatos/{id}/clientes/{cnpj}", async (HttpContext ctx, int id, string cnpj) =>
{
    if (!AuthAdmin(ctx)) return Results.Unauthorized();
    await using var conn = new NpgsqlConnection(connStr);
    await conn.ExecuteAsync(
        @"DELETE FROM ""ContatoClientes"" WHERE ""ContatoId"" = @id AND ""ClienteCNPJ"" = @cnpj",
        new { id, cnpj });
    return Results.Ok(new { ok = true });
});

// Lista todos os clientes únicos com XMLs (para vincular a contadores)
app.MapGet("/api/admin/clientes", async (HttpContext ctx) =>
{
    if (!AuthAdmin(ctx)) return Results.Unauthorized();
    await using var conn = new NpgsqlConnection(connStr);
    var rows = await conn.QueryAsync(
        @"SELECT ""ClienteCNPJ"" AS cnpj, ""ClienteNome"" AS nome, COUNT(*) AS qtd
          FROM ""Xmls""
          GROUP BY ""ClienteCNPJ"", ""ClienteNome""
          ORDER BY ""ClienteNome""");
    return Results.Ok(rows);
});

// ════════════════════════════════════════════════════════════════════════════
// Background cleanup — apaga XMLs mais antigos que RetencaoDias (1× por dia)
// ════════════════════════════════════════════════════════════════════════════
_ = Task.Run(async () =>
{
    await Task.Delay(TimeSpan.FromMinutes(5)); // aguarda app inicializar
    while (true)
    {
        try
        {
            await using var conn = new NpgsqlConnection(connStr);
            var dias = await conn.ExecuteScalarAsync<int>(
                @"SELECT ""RetencaoDias"" FROM ""AdminConfig"" WHERE ""Id"" = 1");
            if (dias > 0)
                await conn.ExecuteAsync(
                    @"DELETE FROM ""Xmls"" WHERE ""AtualizadoEm"" < NOW() - (@d || ' days')::INTERVAL",
                    new { d = dias });
        }
        catch { /* falha silenciosa */ }
        await Task.Delay(TimeSpan.FromHours(24));
    }
});

// ════════════════════════════════════════════════════════════════════════════
// GET /api/versao-coletor — versão do SqlXmlColetor para auto-update
// Env vars: VERSAO_COLETOR_ATUAL (ex: "1.0.0.0"), UPDATE_COLETOR_URL (URL do ZIP)
// Se VERSAO_COLETOR_ATUAL não estiver definida, retorna string vazia → clientes ignoram
// ════════════════════════════════════════════════════════════════════════════
app.MapGet("/api/versao-coletor", () =>
{
    var versao = Environment.GetEnvironmentVariable("VERSAO_COLETOR_ATUAL") ?? "";
    var url    = Environment.GetEnvironmentVariable("UPDATE_COLETOR_URL")   ?? "";
    return Results.Ok(new { versao, url });
});

app.Run();

// ── DTOs ─────────────────────────────────────────────────────────────────────
record XmlPayload(
    string? Chave, string? ClienteCnpj, string? ClienteNome,
    string? Tipo, string? Status, int? Numero,
    DateOnly? DataEmissao, string? XmlAutorizado, string? XmlCancelamento);

record LoginPayload(string? Login, string? Senha);
record AdminLoginPayload(string? Senha);
record AdminConfigPayload(int XmlSyncIntervalMinutos, int RetencaoDias = 15);
record NovoContatoPayload(string? Login, string? Senha, string? Nome);
record AlterarSenhaPayload(string? Senha);
record VincularClientePayload(string? ClienteCnpj);
record DownloadZipPayload(string[]? Chaves);

class ContatoRow { public int Id; public string Login = ""; public string SenhaHash = ""; public string Nome = ""; public bool Ativo; }
class XmlRow     { public string Chave = ""; public string ClienteCNPJ = ""; public string Tipo = ""; public string Status = ""; public string? XmlAutorizado; public string? XmlCancelamento; }
