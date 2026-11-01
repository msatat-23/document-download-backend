// Opt-in helper: obtain a token with the request's actual auth cookie.
// Requests without .csrf() stay untouched, including negative security tests.
function withCsrf(api) {
  const wrapped = {};
  for (const method of ['get', 'post', 'put', 'patch', 'delete', 'head', 'options']) {
    wrapped[method] = (...args) => {
      const test = api[method](...args);
      test.csrf = () => {
        const end = test.end.bind(test);
        test.end = callback => {
          const cookie = test.get('Cookie');
          const bootstrap = api.get('/auth/csrf').set('Origin', process.env.APP_ORIGIN);
          if (cookie) bootstrap.set('Cookie', cookie);
          bootstrap.expect(200).then(response => {
            const seed = (response.headers['set-cookie'] ?? []).map(value => value.split(';')[0]);
            const cookies = [...(Array.isArray(cookie) ? cookie : cookie ? [cookie] : []), ...seed];
            if (cookies.length) test.set('Cookie', cookies);
            if (!test.get('Origin')) test.set('Origin', process.env.APP_ORIGIN);
            test.set('X-CSRF-Token', response.body.csrfToken);
            end(callback);
          }).catch(callback);
          return test;
        };
        return test;
      };
      return test;
    };
  }
  return wrapped;
}
module.exports = { withCsrf };
