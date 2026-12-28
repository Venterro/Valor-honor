# Valor Honor: база даних (Supabase)

## Як застосувати (новий проєкт Supabase)
Виконайте файли з `supabase/migrations/` по черзі в SQL Editor (або `supabase db push`):
1. `..._access.sql`: профілі, ролі, дозволи, розділи, журнал
2. `..._content.sql`: статті, версії, пропозиції, модерація, меню, налаштування
3. `..._domain.sql`: держави, персонажі, історія, карти тощо
4. `..._storage.sql`: приватне сховище файлів

У налаштуваннях Auth увімкніть підтвердження пошти та TOTP (двофакторну автентифікацію).

## Перший головний адміністратор
Зареєструйте акаунт, потім у SQL Editor (замініть пошту):

    insert into public.user_roles (user_id, role_id)
    select u.id, r.id from auth.users u, public.roles r
    where u.email = 'you@example.com' and r.key = 'super_admin';

## Ролі
| Роль | Може |
|---|---|
| super_admin, administrator | усе; головного адміністратора адміністратор не чіпає |
| editor_in_chief | створювати, редагувати, публікувати, видаляти, модерувати |
| editor | створювати, редагувати, публікувати (можна обмежити розділом) |
| moderator | модерувати пропозиції, без публікації |
| author | створювати свої чернетки, надсилати пропозиції |
| user | читати опубліковане, надсилати пропозиції |

Гість (anon) не має доступу. Керування користувачами, ролями, розділами, налаштуваннями
та читання журналу вимагають сесії з 2FA (aal2). Доки застосунок не має екрана 2FA,
ці дії через API не працюватимуть.

## Виклики з застосунку
- `review_submission(id, 'under_review'|'revision_requested'|'approved'|'rejected'|'published', comment)`
- `assign_submission(id, user_id)`
- `restore_version(article_id, version)`
- `set_user_status(user_id, 'active'|'blocked'|'deactivated')`

Налаштування `auto_publish` (за замовчуванням false) публікує пропозицію одразу після схвалення.

## Відмінності від переліку таблиць у ТЗ
| У ТЗ | У схемі |
|---|---|
| custom_fields, custom_field_values | content_types.fields та articles.attributes |
| categories, article_categories | tags, article_tags, розділи |
| country_symbols | стовпці countries |
| country_military, country_economy | economic_indicators (показник за роком) |
| military_units, conflicts, commanders, awards | military_organizations.parent_id, historical_events (war), character_positions, character_awards |
| borders_history, administrative_regions | territories (роки чинності, kind) |
| alliances, treaties, disputes, resources | статті + organization_members, documents, article_relations |
| country_governments, technology_developments | статті та зв'язки; окремих таблиць немає |
| historical_years | обчислюється з дат подій |
| search_index | articles.search |
| submission_reviews | moderation_history |
| user_sessions | auth.sessions у Supabase |

## Що ще не покрито
- Пропозиції та версії охоплюють статті (назва, опис, текст, власні поля). Зміни в предметних
  таблицях (наприклад, населення держави) фіксуються лише в audit_logs.
- Обмеження частоти запитів і резервне копіювання налаштовуються окремо.
- Перевірка вмісту завантажених файлів потребує серверного коду.

## Тести
`supabase/tests/` перевірено на локальному PostgreSQL 16 + PostGIS з імітацією auth і storage,
не на справжньому Supabase. Порядок: supabase_stub.sql, міграції, rls_test.sql,
лише в порожній локальній базі.
