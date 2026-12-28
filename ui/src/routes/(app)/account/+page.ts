import { api, type ActiveSession } from '#lib/api.js';
import { guard } from '#lib/load.js';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ depends }) => {
	depends('app:account');
	return { sessions: await guard(api<ActiveSession[]>('GET', '/sessions')) };
};
