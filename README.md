# Incendia.Identity.Mongo

[![NuGet](https://img.shields.io/nuget/v/Incendia.Identity.Mongo.svg)](https://www.nuget.org/packages/Incendia.Identity.Mongo)

**Incendia.Identity.Mongo** is a MongoDB storage provider for **ASP.NET Core Identity**, built on top of
[Incendia.MongoTracker](https://github.com/lncendia/MongoTracker).

Unlike traditional MongoDB Identity implementations, **documents are not replaced** on update.
All changes are tracked and persisted as **minimal atomic update operations**, preserving concurrency,
performance, and compatibility with large documents.

The library integrates seamlessly with `Microsoft.AspNetCore.Identity` and **does not require
modifying existing `IdentityUser` or `IdentityRole` models**.

---

## Key Principles

* **Atomic updates** instead of full document replacement
* **No custom base classes required**
* **Compatible with standard ASP.NET Identity**
* **Extensible tracking model via Incendia.MongoTracker**
* **Works with existing IdentityUser / IdentityRole**

---

## Features

* **ASP.NET Identity Stores**

  * UserStore
  * RoleStore
  * UserOnlyStore (for systems without roles)

* **Change Tracking**

  * Powered by Incendia.MongoTracker
  * Tracks nested objects and collections
  * Generates minimal `$set`, `$push`, `$pull`, `$currentDate` updates

* **No Model Lock-in**

  * Works with `IdentityUser<TKey>` and `IdentityRole<TKey>`
  * You may inherit or use original types as-is

* **Configurable Collections**

  * Custom users and roles collection names

* **Extensible Model Configuration**

  * Extend MongoTracker configuration for Identity models
  * Plug in your own `IdentityModelBuilder`

* **Override-friendly Stores**

  * Any store can be replaced or extended via DI

---

## Installation

```bash
dotnet add package Incendia.Identity.Mongo
```

---

## Basic Usage

```csharp
builder.Services
  .AddIdentity<AppUser, AppRole>(options =>
  {
    options.Lockout.AllowedForNewUsers = true;
    options.Lockout.DefaultLockoutTimeSpan = TimeSpan.FromMinutes(15);
    options.Lockout.MaxFailedAccessAttempts = 10;
    options.SignIn.RequireConfirmedEmail = true;
  })
  .AddMongoStores(options =>
  {
    options.Database = MongoDbProvider.Client.GetDatabase(database);

    // configure collections if needed
    options.UsersCollection = "Users";
    options.RolesCollection = "Roles";
  })
  .AddDefaultTokenProviders();
```

---

## Incendia.MongoTracker Model Configuration

Incendia.Identity.Mongo exposes MongoTracker’s model builder so you can **extend tracking behavior**
for Identity entities.

### Example

```csharp
builder.Services
  .AddIdentity<AppUser, AppRole>()
  .AddMongoStores(
    options =>
    {
      options.Database = MongoDbProvider.Client.GetDatabase(database);
    },
    model =>
    {
      // MongoUser is a wrapper for your AppUser, it should be listed here
      model.Entity<MongoUser<Guid, AppUser>>(e =>
      {
        e.Property(u => u.User.Profile).IsTrackedObject();
        e.Property(u => u.User.Images).IsCollection();
        e.Property(u => u.User.LastModified).IsVersion();
      });

      // The basic properties do not need to be configured here,
      // they will be automatically added if not redefined.
    })
  .AddDefaultTokenProviders();
```

This allows:

* Partial updates of Identity documents
* Safe concurrent writes
* Fine-grained control over nested structures

---

## Custom Identity Model Builder

For advanced scenarios, you can implement your own configurator:

```csharp
var builder = new IdentityModelBuilder();
builder.Entity<MongoUser<Guid, AppUser>>(e =>
{
  e.Property(x => x.Id).IsIdentifier();
  e.Property(x => x.LastModified).IsVersion();
});
```

Register it **before** calling `AddMongoStores`:

```csharp
builder.Services.AddSingleton(builder);
```

---

## Custom Stores

All Identity stores are registered via DI and can be overridden.

```csharp
builder.Services.AddScoped<IUserStore<AppUser>, CustomUserStore>();
```

This allows:

* Custom persistence logic
* Additional validation
* Auditing, logging, or soft deletes

---

## User-Only Mode (No Roles)

For systems that do not require roles:

```csharp
builder.Services
  .AddIdentityCore<AppUser>()
  .AddMongoStores(options =>
  {
    options.Database = MongoDbProvider.Client.GetDatabase(database);
  })
```

---

## Why Incendia.Identity.Mongo?

| Feature                   | Incendia.Identity.Mongo | Typical Mongo Identity |
| ------------------------- | ------------- | ---------------------- |
| Atomic updates            | ✅             | ❌                      |
| Partial document writes   | ✅             | ❌                      |
| MongoDB concurrency-safe  | ✅             | ❌                      |
| Works with IdentityUser   | ✅             | ❌                      |
| Nested object tracking    | ✅             | ❌                      |
| Extensible model tracking | ✅             | ❌                      |

---

## License

Distributed under the MIT License.

---

## Feedback

Questions, suggestions, and issues are welcome:
[GitHub Issues](https://github.com/lncendia/Incendia.Identity.Mongo/issues)
