# Bubble Users

## Назначение

Микросервис для управления пользователями в проекте [Bubble](https://github.com/customerchik/Bubble-Messenger-Server).

Используется для регистрации, авторизации, получения информации о пользователях и обеспечения транспортной безопасности (замена TLS).

## Функционал

- Отвечает за уровень транспортной безопасности (заменяет TLS).
- Позволяет регистрировать пользователей, проверяя, соответствуют ли логин, имя пользователя и пароль установленным требованиям.
- Способствует авторизации пользователей и управляет их сессиями.
- Позволяет добавлять аватары пользователей.
- Позволяет получать информацию об авторизованных пользователях по логину и ID устройства.
- Позволяет получать информацию о пользователях по ID.
- Позволяет выполнять поиск среди всех пользователей.

## RPC запросы

```protobuf
service UsersService {
  rpc TLS(TLSRequest) returns (TLSResponse);
  rpc Register(RegisterRequest) returns (RegisterResponse);
  rpc AddUserAvatarPath(AddUserAvatarPathRequest) returns (AddUserAvatarPathResponse);
  rpc GetUserAvatarPath(GetUserAvatarPathRequest) returns (GetUserAvatarPathResponse);
  rpc Auth(AuthRequest) returns (AuthResponse);
  rpc GetAuthInfo(GetAuthInfoRequest) returns (GetAuthInfoResponse);
  rpc Search(SearchRequest) returns (SearchResponse);
  rpc GetInfoByID(GetInfoByIDRequest) returns (GetInfoByIDResponse);
}
```

Подробнее в файле `proto/users.proto`.

## Переменные окружения

Для корректной работы необходимы следующие переменные окружения:

- `REDIS_HOST` — адрес Redis БД в формате `host:port`
- `DB_HOST` — адрес БД без порта
- `DB_PORT` — порт БД
- `DB_USER` — пользователь БД
- `DB_PASSWORD` — пароль пользователя БД
- `DB_NAME` — название БД

## Порты

Для корректной работы необходимо открыть порт `8086` для взаимодействия микросервисов через gRPC.
