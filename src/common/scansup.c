/*-------------------------------------------------------------------------
 * scansup.c
 *		Shared frontend/backend code for SQL scanner
 *
 * This contains the common low-level functions needed in both frontend and
 * backend, to verify scanner rules are being obeyed.
 *
 * Portions Copyright (c) 2022-2023, PostgreSQL Global Development Group
 *
 * IDENTIFICATION
 *	  src/common/scansup.c
 *
 *-------------------------------------------------------------------------
 */

#ifndef FRONTEND
#include "postgres.h"
#else
#include "postgres_fe.h"
#endif

#include "common/scansup.h"

bool
validNamedOperator(const char *name)
{
	size_t	len = strlen(name);
	bool	valid_identifier;
	char   *tmp;

	if (len < 3 || len >= NAMEDATALEN)
	   return false;

	if (name[0] != ':' || name[len-1] != ':')
		return false;

	tmp = pstrdup(name);

	// Disregard the delimiters
	tmp[len-1] = '\0';
	tmp += 1;
	valid_identifier = validIdentifier(tmp);
	tmp -= 1;
	pfree(tmp);

	return valid_identifier;
}

/*
 * Function to resemble the same check as the following lex rules:
 *
 * ident_start		[A-Za-z\200-\377_]
 * ident_cont		[A-Za-z\200-\377_0-9\$]
 *
 * Note: this function does not check if the identifier length is less than
 * NAMEDATALEN.
 */
bool
validIdentifier(const char *name)
{
	uint8	c;
	size_t	i, len = strlen(name);

	/*
	 * self			,()[].;:+-*%/^<>=
	 * op_chars		~!@#^&|`?+-*%/<>=
	 *	 			~!@#^&|`?%
	 */

	c = name[0];
	if ( !( c == '_'
		|| (c >='A' && c <= 'Z')
		|| (c >='a' && c <= 'z')
		|| (c >= 0200 && c <= 0377)))
	{
		return false;
	}

	for (i = 1; i < len; ++i)
	{
		c = name[i];
		if ( !( c == '_' || c == '$'
			|| (c >='A' && c <= 'Z')
			|| (c >='a' && c <= 'z')
			|| (c >='0' && c <= '9')
			|| (c >= 0200 && c <= 0377)))
		{
			return false;
		}
	}

	return true;
}
