import { http, HttpResponse } from 'msw';
import { setupServer } from 'msw/node';

export const API = 'http://localhost:3000';
// jsdom's origin is the dev server's, so an unstubbed config.json reaches whatever listens on :3000.
export const server = setupServer(http.get(`${API}/dashboard/config.json`, () => HttpResponse.json({})));
